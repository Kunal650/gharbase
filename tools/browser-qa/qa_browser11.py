#!/usr/bin/env python3
"""Task 360 Browser QA11: canonical v40 (board 269) new surface:
report-schedule step-up UI (Audit10 auth L1, canonical v40:
disable / retention-lowering needs admin password; enable /
retention-raising session-only) + run-now report history. Headless
Chromium via CDP, stdlib only. Real UI clicks/typing/keys.
Fake data, localhost only, nothing pushed/spent."""
import base64, json, os, re, shutil, socket, struct, subprocess
import sys, threading, time, urllib.request
from pathlib import Path

import sys as _s
HERE = Path(__file__).resolve().parent
REPO = HERE / "repo"
SHOTS = HERE / "screenshots"
DATA = HERE / "data-qa"
CHROME = Path.home() / ".cache/ms-playwright/chromium_headless_shell-1260/chrome-headless-shell-linux64/chrome-headless-shell"
PORT, CDP_PORT = 8811, 9353
BASE = f"http://127.0.0.1:{PORT}"
EMAIL = "qa360-admin@example.test"
PASSWORD = "-".join(["Qa360", "Mausam", "Kitab", "Chai", "9!x"])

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

WRONG = "-".join(["galat", "password", "360"])

def dlg_state(cdp):
    return cdp.ev("""(() => { const d = document.querySelector('dialog');
      if (!d) return null; const i = d.querySelector('input');
      const lab = d.querySelector('label');
      const p = d.querySelector('p');
      const btns = [...d.querySelectorAll('button')];
      const r = e => { const b=e.getBoundingClientRect();
        return {x:b.x,y:b.y,w:b.width,h:b.height,
                right:b.right,bottom:b.bottom}; };
      return {open: d.open, cls: d.className,
        labelledby: d.getAttribute('aria-labelledby'),
        labelTag: lab ? 'LABEL' : (p ? 'P' : null),
        labelId: lab && lab.id, labelFor: lab && lab.htmlFor,
        labelText: (lab||p) && (lab||p).textContent,
        inputId: i && i.id, type: i && i.type,
        autocomplete: i && i.autocomplete,
        aria: i && i.getAttribute('aria-label'),
        focused: document.activeElement === i,
        okText: btns[0] && btns[0].textContent,
        cancelText: btns[1] && btns[1].textContent,
        dlgRect: r(d), inputRect: i && r(i),
        okRect: btns[0] && r(btns[0])};
    })()""")

def focus_id(cdp):
    return cdp.ev("document.activeElement === document.body ? 'BODY' : "
                  "(document.activeElement.id || document.activeElement.tagName)")

def err_text(cdp):
    return cdp.ev("document.getElementById('error-box').hidden ? '' : "
                  "document.getElementById('error-box').textContent")

def key(cdp, k, code, vk, modifiers=0):
    for t in ("keyDown", "keyUp"):
        cdp.call("Input.dispatchKeyEvent", type=t, key=k, code=code,
                 windowsVirtualKeyCode=vk, modifiers=modifiers)
    time.sleep(0.3)

MEMBER = "qa342-member@example.test"

def member_state(cdp):
    return cdp.ev("""(() => { const li=[...document.querySelectorAll(
        '#users-list li')].find(x=>x.textContent.includes(%s));
      if(!li) return null;
      return {text: li.textContent,
        buttons:[...li.querySelectorAll('button')].map(
          b=>b.getAttribute('aria-label')||b.textContent)}; })()"""
        % json.dumps(MEMBER))

def click_member_btn(cdp, label_part):
    return cdp.ev("""(() => { const li=[...document.querySelectorAll(
        '#users-list li')].find(x=>x.textContent.includes(%s));
      const b=li && [...li.querySelectorAll('button')].find(
        x=>(x.getAttribute('aria-label')||'').includes(%s));
      if(!b) return false;
      b.scrollIntoView({block:'center'}); b.focus(); b.click();
      return true; })()""" % (json.dumps(MEMBER), json.dumps(label_part)))

def click_hook_btn(cdp, name, text_part):
    return cdp.ev("""(() => { const li=[...document.querySelectorAll(
        '#webhooks-list li')].find(x=>x.textContent.includes(%s));
      const b=li && [...li.querySelectorAll('button')].find(
        x=>x.textContent.includes(%s));
      if(!b) return false;
      b.scrollIntoView({block:'center'}); b.focus(); b.click();
      return true; })()""" % (json.dumps(name), json.dumps(text_part)))

def clear_err(cdp):
    cdp.ev("document.getElementById('error-box').textContent='';"
           "document.getElementById('error-box').hidden=true")

def dialog_submit(cdp, pw):
    cdp.fill("dialog input", pw)
    cdp.ev("document.querySelector('dialog button[type=submit]').click()")

def dialog_cancel(cdp):
    cdp.ev("[...document.querySelectorAll('dialog button')]"
           ".find(b=>b.type==='button').click()")
    return cdp.wait("!document.querySelector('dialog')")

def wait_dialog(cdp):
    return cdp.wait("!!document.querySelector('dialog[open] "
                    "input[type=password]')", timeout=10)

def status_text(cdp):
    return cdp.ev("document.getElementById('report-status').textContent")

def sched_api(cdp):
    return cdp.ev("(async () => { const r = await fetch('/api/v1/reports');"
                  " const j = await r.json(); const s = j.data.schedule;"
                  " return {enabled: s.enabled, retention: s.retention,"
                  " history: (s.history||[]).length}; })()")

def wait_api(cdp, key, val, timeout=15):
    end=time.time()+timeout
    while time.time()<end:
        if sched_api(cdp).get(key)==val: return True
        time.sleep(0.3)
    return False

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
    profile = HERE / "chrome-profile"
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
        check("board loads logged out, passed=269 (v40 canonical)", cdp.wait(
            "!document.getElementById('view-board').hidden && "
            "document.getElementById('tasks-passed').textContent.trim()==='269'"))
        vt = cdp.ev("document.getElementById('board-progressbar')"
                    ".getAttribute('aria-valuetext')")
        check("board progressbar aria-valuetext 2.69% (269 / 10000)",
              vt == "2.69% (269 / 10000)", vt)
        cdp.shot("1-board.png")

        cdp.ev("location.hash = '#/setup'")
        cdp.wait("!document.getElementById('view-setup').hidden")
        cdp.fill("#setup-email", EMAIL)
        cdp.fill("#setup-password", PASSWORD)
        cdp.fill("#setup-token", token[0])
        cdp.click("#setup-submit")
        check("setup creates admin + logs in", cdp.wait(
            "!document.getElementById('logout-btn').hidden && "
            f"document.getElementById('user-label').textContent.includes({json.dumps(EMAIL)})",
            timeout=20), err_text(cdp))
        check("setup password+token cleared after submit",
              cdp.ev("document.getElementById('setup-password').value==='' && "
                     "document.getElementById('setup-token').value===''"))

        # --- Reports view, schedule starts disabled (default).
        cdp.click("[data-nav=reports]")
        check("reports view loads, schedule off by default", cdp.wait(
            "!document.getElementById('view-reports').hidden && "
            "document.getElementById('report-status').textContent"
            ".includes('बंद है')", timeout=20), status_text(cdp))
        s0 = sched_api(cdp)
        check("API schedule default disabled, retention 30",
              s0["enabled"] is False and s0["retention"] == 30, s0)

        # Enable: session-only, NO step-up dialog (Audit10 L1 rule).
        cdp.click("#report-enabled")
        cdp.click("#report-save-btn")
        check("enable saves session-only (no dialog), status चालू है",
              cdp.wait("document.getElementById('report-status').textContent"
                       ".includes('चालू है') && "
                       "!document.querySelector('dialog[open]')",
                       timeout=15), status_text(cdp))
        check("API schedule enabled after session-only save",
              sched_api(cdp)["enabled"] is True, sched_api(cdp))

        # Raise retention 30 -> 40: session-only, no dialog.
        cdp.fill("#report-retention", "40")
        cdp.click("#report-save-btn")
        check("retention raise 30->40 session-only (no dialog)",
              cdp.wait("!document.querySelector('dialog[open]')",
                       timeout=10)
              and sched_api(cdp)["retention"] == 40, sched_api(cdp))

        # Lower retention 40 -> 35: destructive, step-up dialog.
        cdp.fill("#report-retention", "35")
        cdp.click("#report-save-btn")
        check("retention lowering opens step-up dialog", wait_dialog(cdp))
        st = dlg_state(cdp)
        check("dialog a11y: labelledby->label for, masked, focused, Hindi",
              st["labelledby"] and st["labelledby"] == st["labelId"]
              and st["labelTag"] == "LABEL"
              and st["labelFor"] == st["inputId"]
              and st["type"] == "password" and st["focused"]
              and "admin password" in (st["labelText"] or "")
              and st["cls"] == "secret-dialog", st)
        cdp.shot("2-retention-dialog.png")
        check("cancel retention lowering: dialog closes, retention still 40",
              dialog_cancel(cdp) and sched_api(cdp)["retention"] == 40,
              sched_api(cdp))
        fid = focus_id(cdp)
        check("focus after cancel back on save button",
              fid == "report-save-btn", fid)

        # Wrong password: error in place, no bounce, retention unchanged.
        cdp.click("#report-save-btn")
        check("retention lowering reopens for wrong pw", wait_dialog(cdp))
        clear_err(cdp); dialog_submit(cdp, WRONG)
        check("wrong step-up retention: error in place, no bounce, still 40",
              cdp.wait("location.hash==='#/reports' && "
                       "document.getElementById('error-box').textContent"
                       ".includes('तुम login हो')", timeout=15)
              and sched_api(cdp)["retention"] == 40, err_text(cdp))

        # Correct password: retention 35 saved.
        cdp.click("#report-save-btn")
        check("retention lowering reopens for correct pw", wait_dialog(cdp))
        dialog_submit(cdp, PASSWORD)
        check("correct step-up lowers retention to 35",
              wait_api(cdp, "retention", 35), sched_api(cdp))

        # Disable: destructive, step-up dialog. Cancel first.
        cdp.click("#report-enabled")
        cdp.click("#report-save-btn")
        check("disable opens step-up dialog", wait_dialog(cdp))
        check("cancel disable: schedule still enabled",
              dialog_cancel(cdp) and sched_api(cdp)["enabled"] is True,
              sched_api(cdp))
        # Wrong password.
        cdp.click("#report-save-btn")
        check("disable reopens for wrong pw", wait_dialog(cdp))
        clear_err(cdp); dialog_submit(cdp, WRONG)
        check("wrong step-up disable: error in place, still enabled",
              cdp.wait("location.hash==='#/reports' && "
                       "document.getElementById('error-box').textContent"
                       ".includes('तुम login हो')", timeout=15)
              and sched_api(cdp)["enabled"] is True, err_text(cdp))
        # Correct password: disabled, status बंद है.
        cdp.click("#report-save-btn")
        check("disable reopens for correct pw", wait_dialog(cdp))
        dialog_submit(cdp, PASSWORD)
        check("correct step-up disables schedule (status बंद है)",
              cdp.wait("document.getElementById('report-status').textContent"
                       ".includes('बंद है')", timeout=15)
              and wait_api(cdp, "enabled", False), status_text(cdp))

        # Run-now report + history view button (named aria-label).
        cdp.click("#report-run-btn")
        check("run-now creates report in history", cdp.wait(
            "document.querySelectorAll('#report-history li button').length>=1",
            timeout=30))
        hist_btn = cdp.ev("(() => { const b=document.querySelector("
                          "'#report-history li button');"
                          " return b && b.getAttribute('aria-label'); })()")
        check("history view button has named aria-label",
              bool(hist_btn) and len(hist_btn) > 5, hist_btn)
        cdp.ev("document.querySelector('#report-history li button').click()")
        check("history view opens report viewer (aggregates, no row data)",
              cdp.wait("!document.getElementById('report-text-details').hidden"
                       " && document.getElementById('report-summary')"
                       ".textContent.length>0", timeout=15))
        cdp.shot("3-report-viewer.png")

        # Mobile dialog layout: re-enable (session-only), then disable
        # attempt opens dialog at 390px.
        cdp.call("Emulation.setDeviceMetricsOverride", width=390,
                 height=844, deviceScaleFactor=2, mobile=True)
        cdp.ev("document.getElementById('report-enabled').checked=true")
        cdp.click("#report-save-btn")
        cdp.wait("document.getElementById('report-status').textContent"
                 ".includes('चालू है')", timeout=15)
        cdp.ev("document.getElementById('report-enabled').checked=false")
        cdp.click("#report-save-btn")
        check("mobile disable dialog opens", wait_dialog(cdp))
        st = dlg_state(cdp)
        check("mobile 390px: no h-overflow, dialog within viewport",
              cdp.ev("document.documentElement.scrollWidth <= 391")
              and st["dlgRect"]["x"] >= 0
              and st["dlgRect"]["right"] <= 391, st["dlgRect"])
        cdp.shot("4-mobile-dialog.png")
        dialog_cancel(cdp)
        cdp.call("Emulation.setDeviceMetricsOverride", width=1280,
                 height=900, deviceScaleFactor=1, mobile=False)

        check("typed wrong password not in DOM text",
              cdp.ev(f"!document.body.innerText.includes({json.dumps(WRONG)})"))
        check("no native window.prompt dialogs",
              all(not d.startswith("prompt") for d in dialogs), dialogs)
        real = [e for e in console_errors
                if "Failed to load resource" not in e]
        check("no console errors/exceptions", len(real) == 0,
              "; ".join(real)[:300])
    finally:
        if chrome:
            chrome.terminate()
        server.terminate()
        for p in (DATA, profile):
            if p.exists():
                shutil.rmtree(p, ignore_errors=True)
    passed = sum(1 for _, ok, _ in checks if ok)
    print(f"\nQA11: {passed}/{len(checks)} checks passed")
    (HERE / "results.json").write_text(json.dumps(
        {"passed": passed, "total": len(checks),
         "checks": [{"name": n, "ok": ok, "detail": d}
                    for n, ok, d in checks],
         "console_errors": console_errors, "native_dialogs": dialogs},
        ensure_ascii=False, indent=1), encoding="utf-8")
    sys.exit(0 if passed == len(checks) else 1)

if __name__ == "__main__":
    main()
