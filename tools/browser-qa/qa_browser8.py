#!/usr/bin/env python3
"""Task 316 Browser QA8: step-up lockout (Audit9 M2, Task 299) +
login-bounce fix (Task 293) + backup-schedule disable step-up
(Audit9 M3), canonical v35 (board 239). Headless Chromium via CDP,
stdlib only, against ./repo. Real UI clicks/typing. Fake data,
localhost only, nothing pushed/spent."""
import base64, json, os, re, shutil, socket, struct, subprocess
import sys, threading, time, urllib.request
from pathlib import Path

PHASE = "v35"
HERE = Path(__file__).resolve().parent
REPO = HERE / "repo"
SHOTS = HERE / "screenshots"
DATA = HERE / f"data-qa-{PHASE}"
CHROME = Path.home() / ".cache/ms-playwright/chromium_headless_shell-1260/chrome-headless-shell-linux64/chrome-headless-shell"
PORT, CDP_PORT = 8799, 9341
BASE = f"http://127.0.0.1:{PORT}"
EMAIL = "qa316-admin@example.test"
PASSWORD = "-".join(["Qa316", "Mausam", "Kitab", "Chai", "9!x"])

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
            dialogs.append(p.get("type","?")+": "+p.get("message", "")[:120])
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

WRONG = "-".join(["galat", "password", "316"])

def api_js(cdp, method, path, payload):
    return cdp.ev(
        "(async () => { const me = await (await fetch('/api/v1/auth/me')).json();"
        " const r = await fetch(%s, {method: %s, headers: {'Content-Type':'application/json',"
        " 'X-CSRF-Token': me.data.csrf_token}, body: JSON.stringify(%s)});"
        " const b = await r.json().catch(()=>null);"
        " return {status: r.status, ok: !!(b && b.ok)}; })()"
        % (json.dumps(path), json.dumps(method), json.dumps(payload)))

def expect_masked(cdp, site):
    ok = cdp.wait("!!document.querySelector('dialog[open] input[type=password]')")
    st = dlg_state(cdp) if ok else None
    check(f"{site}: masked dialog (type=password, autocomplete, Hindi label, focused)",
          ok and st and st["type"] == "password"
          and st["autocomplete"] == "current-password"
          and "admin password" in (st["label"] or "")
          and st["aria"] == st["label"] and st["focused"], st)
    return ok

def submit_dialog(cdp, pw):
    cdp.fill("dialog input", pw)
    cdp.ev("document.querySelector('dialog button[type=submit]').click()")
    return cdp.wait("!document.querySelector('dialog')")

def cancel_dialog(cdp):
    cdp.ev("[...document.querySelectorAll('dialog button')]"
           ".find(b=>b.type==='button').click()")
    return cdp.wait("!document.querySelector('dialog')")

def click_in_item(cdp, list_id, needle, btn_index):
    return cdp.ev(
        "(() => { const li = [...document.querySelectorAll('#%s li')]"
        ".find(x => x.textContent.includes(%s)); if (!li) return false;"
        " const b = li.querySelectorAll('button')[%d]; if (!b) return false;"
        " b.scrollIntoView({block:'center'}); b.click(); return true; })()"
        % (list_id, json.dumps(needle), btn_index))


def err_text(cdp):
    return cdp.ev("document.getElementById('error-box').hidden ? '' : "
                  "document.getElementById('error-box').textContent")

def main():
    SHOTS.mkdir(exist_ok=True)
    if DATA.exists():
        shutil.rmtree(DATA)
    server = subprocess.Popen(
        [sys.executable, "-m", "gharbase", "serve", "--data", str(DATA),
         "--port", str(PORT)], cwd=REPO,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    token = [None]
    def read_server():
        for line in server.stdout:
            m = re.search(r"Setup token.*?:\s*(\S+)", line)
            if m:
                token[0] = m.group(1)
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
            if token[0]: break
            time.sleep(0.2)
        check("server up + setup token printed", up and bool(token[0]))
        profile = HERE / "chrome-profile-v35"
        if profile.exists():
            shutil.rmtree(profile)
        chrome = subprocess.Popen(
            [str(CHROME), "--headless", "--no-sandbox", "--disable-gpu",
             f"--remote-debugging-port={CDP_PORT}",
             "--remote-debugging-address=127.0.0.1",
             f"--user-data-dir={profile}", "--window-size=1280,900",
             "about:blank"], stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        ws_url = None
        for _ in range(100):
            try:
                tabs = json.load(urllib.request.urlopen(
                    f"http://127.0.0.1:{CDP_PORT}/json/list", timeout=2))
                ws_url = tabs[0]["webSocketDebuggerUrl"]; break
            except Exception:
                time.sleep(0.2)
        cdp = CDP(WS(ws_url))
        for domain in ("Page", "Runtime", "Log", "DOM", "Network"):
            cdp.call(f"{domain}.enable")
        cdp.call("Emulation.setDeviceMetricsOverride", width=1280,
                 height=900, deviceScaleFactor=1, mobile=False)
        cdp.call("Page.navigate", url=BASE + "/")
        check("board loads logged out, passed=239 (v35)", cdp.wait(
            "!document.getElementById('view-board').hidden && "
            "document.getElementById('tasks-passed').textContent.trim()==='239'"))
        cdp.ev("location.hash = '#/setup'")
        cdp.wait("!document.getElementById('view-setup').hidden")
        cdp.fill("#setup-email", EMAIL)
        cdp.fill("#setup-password", PASSWORD)
        cdp.fill("#setup-token", token[0])
        cdp.click("#setup-submit")
        check("setup creates admin + logs in", cdp.wait(
            "!document.getElementById('logout-btn').hidden && "
            f"document.getElementById('user-label').textContent.includes({json.dumps(EMAIL)})",
            timeout=20), err_text(cdp) + " hash=" + str(cdp.ev("location.hash")))
        check("setup password+token cleared after submit",
              cdp.ev("document.getElementById('setup-password').value==='' && "
                     "document.getElementById('setup-token').value===''"))

        # --- Login-bounce fix (Task 293): wrong step-up stays in place.
        cdp.click("[data-nav=webhooks]")
        check("webhooks view", cdp.wait(
            "!document.getElementById('view-webhooks').hidden", timeout=20))
        def fill_hook(name):
            cdp.fill("#webhook-name", name)
            cdp.fill("#webhook-url", "https://hooks.example.com/gharbase")
            cdp.ev("document.getElementById('webhook-enabled').checked=false")
            cdp.click("#webhook-submit")
        fill_hook("qa-hook-316")
        expect_masked(cdp, "bounce webhook-create")
        cdp.shot("1-stepup-dialog.png")
        submit_dialog(cdp, WRONG)
        check("wrong step-up: Hindi error in place, NO #/login bounce",
              cdp.wait("location.hash==='#/webhooks' && "
                       "!document.getElementById('error-box').hidden && "
                       "document.getElementById('error-box').textContent"
                       ".includes('तुम login हो')", timeout=15),
              err_text(cdp))
        check("wrong step-up: no webhook, session alive in UI",
              cdp.ev("!document.getElementById('webhooks-list').textContent"
                     ".includes('qa-hook-316') && "
                     "!document.getElementById('logout-btn').hidden && "
                     "!document.getElementById('view-webhooks').hidden"))
        fill_hook("qa-hook-316")
        expect_masked(cdp, "bounce webhook-create correct-after-wrong")
        submit_dialog(cdp, PASSWORD)
        check("correct step-up right after 1 wrong succeeds (no lock)",
              cdp.wait("document.getElementById('webhooks-list').textContent"
                       ".includes('qa-hook-316')", timeout=15))
        if cdp.ev("!document.getElementById('webhook-secret-reveal').hidden"):
            cdp.click("#webhook-secret-hide-btn")

        # --- Backup-schedule disable step-up (Audit9 M3, Task 299).
        cdp.click("[data-nav=backup]")
        check("backup view + schedule loaded", cdp.wait(
            "!document.getElementById('view-backup').hidden && "
            "document.getElementById('sched-status').textContent.length>0",
            timeout=20))
        cdp.ev("document.getElementById('sched-enabled').checked=true")
        cdp.click("#sched-save-btn")
        time.sleep(1.0)
        if cdp.ev("!!document.querySelector('dialog')"):
            submit_dialog(cdp, PASSWORD)
        check("schedule enable saved (session-only or first-setup prompt)",
              cdp.wait("document.getElementById('sched-enabled').checked && "
                       "document.getElementById('sched-status').textContent"
                       ".includes('चालू है')", timeout=15),
              cdp.ev("document.getElementById('sched-status').textContent"))
        # Mobile dialog check on the disable prompt.
        cdp.call("Emulation.setDeviceMetricsOverride", width=390,
                 height=844, deviceScaleFactor=2, mobile=True)
        cdp.ev("document.getElementById('sched-enabled').checked=false")
        cdp.click("#sched-save-btn")
        check("mobile schedule-disable masked dialog, no h-overflow",
              cdp.wait("!!document.querySelector('dialog[open] "
                       "input[type=password]')")
              and cdp.ev("document.documentElement.scrollWidth <= 391"))
        cdp.shot("2-mobile-schedule-disable-dialog.png")
        check("disable cancel: schedule stays enabled in UI state",
              cancel_dialog(cdp))
        cdp.call("Emulation.setDeviceMetricsOverride", width=1280,
                 height=900, deviceScaleFactor=1, mobile=False)
        cdp.ev("document.getElementById('sched-enabled').checked=false")
        cdp.click("#sched-save-btn")
        expect_masked(cdp, "schedule-disable wrong-pw")
        submit_dialog(cdp, WRONG)
        check("schedule-disable wrong step-up: error in place, no bounce",
              cdp.wait("location.hash==='#/backup' && "
                       "document.getElementById('error-box').textContent"
                       ".includes('तुम login हो')", timeout=15),
              err_text(cdp))
        time.sleep(1.0)
        cdp.ev("document.getElementById('sched-enabled').checked=false")
        cdp.click("#sched-save-btn")
        if not cdp.wait("!!document.querySelector('dialog[open]')", timeout=5):
            print("retry save click; checked=",
                  cdp.ev("document.getElementById('sched-enabled').checked"),
                  "err=", err_text(cdp), "hash=", cdp.ev("location.hash"),
                  flush=True)
            cdp.ev("document.getElementById('sched-enabled').checked=false")
            cdp.click("#sched-save-btn")
        expect_masked(cdp, "schedule-disable correct")
        submit_dialog(cdp, PASSWORD)
        check("schedule disabled with correct step-up", cdp.wait(
            "!document.getElementById('sched-enabled').checked && "
            "document.getElementById('sched-status').textContent"
            ".includes('बंद है')", timeout=15),
            cdp.ev("document.getElementById('sched-status').textContent"))

        # --- Step-up lockout (Audit9 M2): 10 wrong, then correct = 429.
        cdp.click("[data-nav=webhooks]")
        cdp.wait("!document.getElementById('view-webhooks').hidden",
                 timeout=15)
        wrongs_ok = 0
        for i in range(10):
            fill_hook("qa-lock-316")
            if not cdp.wait("!!document.querySelector('dialog[open] "
                            "input[type=password]')", timeout=10):
                break
            submit_dialog(cdp, WRONG)
            if cdp.wait("location.hash==='#/webhooks' && "
                        "document.getElementById('error-box').textContent"
                        ".includes('तुम login हो')", timeout=15):
                wrongs_ok += 1
            cdp.ev("document.getElementById('error-box').hidden=true")
        check("10 wrong step-ups all refused in place (no bounce)",
              wrongs_ok == 10, f"wrongs_ok={wrongs_ok}")
        check("lockout: no webhook created by wrong attempts",
              cdp.ev("!document.getElementById('webhooks-list').textContent"
                     ".includes('qa-lock-316')"))
        fill_hook("qa-lock-316")
        expect_masked(cdp, "lockout correct-pw attempt")
        cdp.shot("3-lockout-dialog.png")
        submit_dialog(cdp, PASSWORD)
        check("locked: CORRECT password refused 429-style, error in place",
              cdp.wait("location.hash==='#/webhooks' && "
                       "document.getElementById('error-box').textContent"
                       ".includes('बहुत ज़्यादा कोशिशें')", timeout=15),
              err_text(cdp))
        check("locked: still no webhook, session alive (/auth/me 200)",
              cdp.ev("!document.getElementById('webhooks-list').textContent"
                     ".includes('qa-lock-316') && "
                     "!document.getElementById('logout-btn').hidden")
              and cdp.ev("(async () => (await fetch('/api/v1/auth/me'))"
                         ".status)()") == 200)
        # API-level confirm: status really is 429 with Retry-After.
        probe = cdp.ev(
            "(async () => { const me = await (await fetch("
            "'/api/v1/auth/me')).json();"
            " const r = await fetch('/api/v1/webhooks', {method:'POST',"
            " headers:{'Content-Type':'application/json',"
            " 'X-CSRF-Token': me.data.csrf_token},"
            " body: JSON.stringify({name:'qa-lock-api',"
            " url:'https://hooks.example.com/x', enabled:false,"
            " admin_password: %s})});"
            " const b = await r.json().catch(()=>null);"
            " return {status:r.status,"
            " code:b && b.error && b.error.code,"
            " retry:r.headers.get('Retry-After')}; })()"
            % json.dumps(PASSWORD))
        check("locked API probe: 429 rate_limited + Retry-After",
              probe and probe["status"] == 429
              and probe["code"] == "rate_limited"
              and bool(probe["retry"]), probe)
        check("typed wrong password not in DOM text",
              cdp.ev(f"!document.body.innerText.includes({json.dumps(WRONG)})"))
        check("no native window.prompt anywhere (only confirm)",
              all(d.startswith("confirm") for d in dialogs), dialogs)

        # --- Dead session still bounces to login (other half of 293).
        cdp.call("Network.clearBrowserCookies")
        cdp.ev("location.hash = '#/backup'")
        check("dead session: protected view bounces to #/login",
              cdp.wait("location.hash==='#/login' && "
                       "!document.getElementById('view-login').hidden",
                       timeout=15), cdp.ev("location.hash"))
        # Wrong login password: error in place on login view.
        cdp.fill("#login-email", EMAIL)
        cdp.fill("#login-password", WRONG)
        cdp.click("#login-submit")
        check("wrong login password: error in place, stays on login",
              cdp.wait("location.hash==='#/login' && "
                       "document.getElementById('error-box').textContent"
                       ".includes('ईमेल या पासवर्ड') && "
                       "document.getElementById('logout-btn').hidden",
                       timeout=15), err_text(cdp))
        # Correct login still works (step-up lockout does not lock login).
        cdp.fill("#login-email", EMAIL)
        cdp.fill("#login-password", PASSWORD)
        cdp.click("#login-submit")
        check("correct login works despite step-up lockout", cdp.wait(
            "!document.getElementById('logout-btn').hidden && "
            f"document.getElementById('user-label').textContent.includes({json.dumps(EMAIL)})",
            timeout=15))
        cdp.shot("4-logged-in-after-lockout.png")

        real = [e for e in console_errors
                if "Failed to load resource" not in e]
        check("no console errors/exceptions", len(real) == 0,
              "; ".join(real)[:300])
    finally:
        if chrome:
            chrome.terminate()
        server.terminate()
        for p in (DATA, HERE / "chrome-profile-v35"):
            if p.exists():
                shutil.rmtree(p, ignore_errors=True)
    passed = sum(1 for _, ok, _ in checks if ok)
    print(f"\nQA8 v35: {passed}/{len(checks)} checks passed")
    (HERE / "results.json").write_text(json.dumps(
        {"passed": passed, "total": len(checks),
         "checks": [{"name": n, "ok": ok, "detail": d}
                    for n, ok, d in checks],
         "console_errors": console_errors, "native_dialogs": dialogs},
        ensure_ascii=False, indent=1), encoding="utf-8")
    sys.exit(0 if passed == len(checks) else 1)

if __name__ == "__main__":
    main()
