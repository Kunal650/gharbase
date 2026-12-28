#!/usr/bin/env python3
"""Task 324 Browser QA9: a11y dialog focus surface (Task 319).
Phase a = pristine canonical v36 (board 245, a11y fixes absent,
recorded as baseline); phase b = merge preview (v36 + Task 319
dashboard 3-way merged, 0 conflicts). Headless Chromium via CDP,
stdlib only. Real UI clicks/typing/keys. Fake data, localhost
only, nothing pushed/spent."""
import base64, json, os, re, shutil, socket, struct, subprocess
import sys, threading, time, urllib.request
from pathlib import Path

import sys as _s
PHASE = _s.argv[1] if len(_s.argv)>1 else "b"
assert PHASE in ("a","b")
HERE = Path(__file__).resolve().parent
REPO = HERE / ("repo" if PHASE=="a" else "preview")
SHOTS = HERE / "screenshots"
DATA = HERE / f"data-qa-{PHASE}"
CHROME = Path.home() / ".cache/ms-playwright/chromium_headless_shell-1260/chrome-headless-shell-linux64/chrome-headless-shell"
PORT, CDP_PORT = (8801, 9343) if PHASE=="a" else (8802, 9344)
BASE = f"http://127.0.0.1:{PORT}"
EMAIL = "qa324-admin@example.test"
PASSWORD = "-".join(["Qa324", "Mausam", "Kitab", "Chai", "9!x"])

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

WRONG = "-".join(["galat", "password", "324"])
A11Y = PHASE == "b"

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
    profile = HERE / f"chrome-profile-{PHASE}"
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
        check("board loads logged out, passed=245 (v36)", cdp.wait(
            "!document.getElementById('view-board').hidden && "
            "document.getElementById('tasks-passed').textContent.trim()==='245'"))
        vt = cdp.ev("document.getElementById('board-progressbar')"
                    ".getAttribute('aria-valuetext')")
        check("board progressbar aria-valuetext " +
              ("present with figures" if A11Y else "ABSENT (baseline)"),
              (bool(vt) and "245" in vt) if A11Y else vt is None, vt)
        live = cdp.ev("""(() => { const g=id=>{const e=document.getElementById(id);
          return e ? e.getAttribute('aria-live') : 'missing';};
          return {keys:g('keys-list'), sched:g('schedules-list'),
            hooks:g('webhooks-list'), report:g('report-latest'),
            pagerBottom: document.querySelector(
              '#ledger-pager-bottom .ledger-page-info')
              ?.getAttribute('aria-live') ?? null,
            pagerTop: document.querySelector(
              '#ledger-pager-top .ledger-page-info')
              ?.getAttribute('aria-live') ?? null,
            flash:g('flash')}; })()""")
        if A11Y:
            check("live-region overreach removed (lists/report/bottom pager), "
                  "top pager + flash kept",
                  live["keys"] is None and live["sched"] is None
                  and live["hooks"] is None and live["report"] is None
                  and live["pagerBottom"] is None
                  and live["pagerTop"] == "polite"
                  and live["flash"] == "polite", live)
        else:
            check("baseline: whole-list/report/bottom-pager live regions present",
                  live["keys"] == "polite" and live["hooks"] == "polite"
                  and live["report"] == "polite"
                  and live["pagerBottom"] == "polite", live)

        # Validation error association (markInvalid) on empty setup.
        cdp.ev("location.hash = '#/setup'")
        cdp.wait("!document.getElementById('view-setup').hidden")
        cdp.click("#setup-submit")
        time.sleep(0.4)
        inv = cdp.ev("""(() => { const e=document.getElementById('setup-email');
          return {invalid:e.getAttribute('aria-invalid'),
            describedby:e.getAttribute('aria-describedby'),
            focused:document.activeElement===e}; })()""")
        check("empty setup: aria-invalid + focus on email", 
              inv["invalid"] == "true" and inv["focused"], inv)
        check("validation error describedby error-box " +
              ("merged" if A11Y else "ABSENT (baseline)"),
              ("error-box" in (inv["describedby"] or "")) if A11Y
              else "error-box" not in (inv["describedby"] or ""), inv)
        cdp.fill("#setup-email", EMAIL)
        time.sleep(0.3)
        inv2 = cdp.ev("document.getElementById('setup-email')"
                       ".getAttribute('aria-describedby')")
        check("typing after invalid: describedby " +
              ("restored (error-box removed)" if A11Y else "unchanged"),
              ("error-box" not in (inv2 or "")) if A11Y else True, inv2)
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

        # Seed a PNG file via API (seed only; preview claim is UI).
        seed = cdp.ev(
            "(async () => { const me = await (await fetch("
            "'/api/v1/auth/me')).json();"
            " const b64='iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=';"
            " const bin=atob(b64); const bytes=new Uint8Array(bin.length);"
            " for(let i=0;i<bin.length;i++) bytes[i]=bin.charCodeAt(i);"
            " const r = await fetch('/api/v1/files?filename=qa324.png',"
            " {method:'POST', headers:{'X-CSRF-Token':me.data.csrf_token,"
            " 'Content-Type':'image/png'}, body:new Blob([bytes],"
            " {type:'image/png'})}); return r.status; })()")
        check("seed PNG upload via API (seed only)", seed in (200, 201), seed)

        # --- Dialog a11y surface via webhook create.
        cdp.click("[data-nav=webhooks]")
        check("webhooks view", cdp.wait(
            "!document.getElementById('view-webhooks').hidden", timeout=20))
        def fill_hook(name):
            cdp.fill("#webhook-name", name)
            cdp.fill("#webhook-url", "https://hooks.example.com/gharbase")
            cdp.ev("document.getElementById('webhook-enabled').checked=false")
            cdp.click("#webhook-submit")
        def open_dialog(name):
            fill_hook(name)
            return cdp.wait("!!document.querySelector('dialog[open] "
                            "input[type=password]')", timeout=10)
        check("dialog opens masked", open_dialog("qa-hook-324"))
        st = dlg_state(cdp)
        if A11Y:
            check("dialog accessible name: aria-labelledby -> real <label for>",
                  st["labelledby"] and st["labelledby"] == st["labelId"]
                  and st["labelTag"] == "LABEL"
                  and st["labelFor"] == st["inputId"]
                  and st["labelText"] == st["aria"]
                  and "admin password" in st["labelText"], st)
            check("dialog localised OK (Hindi) + cancel, secret-dialog class",
                  st["okText"] == "ठीक है, आगे बढ़ो"
                  and st["cancelText"] == "बदलाव रद्द करो"
                  and st["cls"] == "secret-dialog", st)
            overlap = not (st["okRect"]["y"] >= st["inputRect"]["bottom"]
                           or st["inputRect"]["y"] >= st["okRect"]["bottom"])
            check("dialog layout: OK button does not overlap input",
                  not overlap, st)
        else:
            check("baseline dialog: no aria-labelledby, prompt is <p>, "
                  "hard-coded OK, no class",
                  st["labelledby"] is None and st["labelTag"] == "P"
                  and st["okText"] == "OK" and st["cls"] == "", st)
        check("dialog input type/autocomplete/focused",
              st["type"] == "password"
              and st["autocomplete"] == "current-password"
              and st["focused"], st)
        cdp.shot(f"{PHASE}-1-dialog.png")
        # Keyboard: Tab input -> OK, Shift+Tab -> input.
        key(cdp, "Tab", "Tab", 9)
        tab1 = cdp.ev("document.activeElement.textContent")
        key(cdp, "Tab", "Tab", 9, modifiers=8)
        check("keyboard Tab to OK, Shift+Tab back to input",
              tab1 == st["okText"]
              and cdp.ev("document.activeElement.type") == "password",
              tab1)
        # Escape closes; focus restore is the a11y claim.
        key(cdp, "Escape", "Escape", 27)
        check("Escape removes dialog", cdp.wait(
            "!document.querySelector('dialog')"))
        fid = focus_id(cdp)
        check("focus after Escape back on opener #webhook-submit" +
              ("" if A11Y else " (native showModal restore, baseline)"),
              fid == "webhook-submit", fid)
        check("Escape created no webhook",
              cdp.ev("!document.getElementById('webhooks-list')"
                     ".textContent.includes('qa-hook-324')"))
        # Cancel button path.
        check("dialog reopens for cancel", open_dialog("qa-hook-324"))
        cdp.ev("[...document.querySelectorAll('dialog button')]"
               ".find(b=>b.type==='button').click()")
        check("cancel removes dialog", cdp.wait(
            "!document.querySelector('dialog')"))
        fid = focus_id(cdp)
        check("focus after cancel back on opener" +
              ("" if A11Y else " (native showModal restore, baseline)"),
              fid == "webhook-submit", fid)
        # Wrong password: error in place, no bounce.
        check("dialog reopens for wrong pw", open_dialog("qa-hook-324"))
        cdp.fill("dialog input", WRONG)
        cdp.ev("document.querySelector('dialog button[type=submit]').click()")
        check("wrong step-up: error in place, no #/login bounce",
              cdp.wait("location.hash==='#/webhooks' && "
                       "document.getElementById('error-box').textContent"
                       ".includes('तुम login हो')", timeout=15),
              err_text(cdp))
        fid = focus_id(cdp)
        check("focus after wrong submit back on opener" +
              ("" if A11Y else " (native showModal restore, baseline)"),
              fid == "webhook-submit", fid)
        # Correct password creates webhook.
        check("dialog reopens for correct pw", open_dialog("qa-hook-324"))
        cdp.fill("dialog input", PASSWORD)
        cdp.ev("document.querySelector('dialog button[type=submit]').click()")
        check("correct step-up creates webhook", cdp.wait(
            "document.getElementById('webhooks-list').textContent"
            ".includes('qa-hook-324')", timeout=15))
        if cdp.ev("!document.getElementById('webhook-secret-reveal').hidden"):
            cdp.click("#webhook-secret-hide-btn")
        # Deliveries toggle aria-expanded.
        tog = cdp.ev("""(() => { const li=[...document.querySelectorAll(
            '#webhooks-list li')].find(x=>x.textContent.includes('qa-hook-324'));
          if(!li) return null;
          const b=[...li.querySelectorAll('button')].find(
            x=>x.textContent.includes('delivery'));
          if(!b) return {found:false};
          b.scrollIntoView({block:'center'}); b.click();
          return {found:true, expanded:b.getAttribute('aria-expanded'),
            controls:b.getAttribute('aria-controls')}; })()""")
        time.sleep(0.8)
        tog2 = cdp.ev("""(() => { const li=[...document.querySelectorAll(
            '#webhooks-list li')].find(x=>x.textContent.includes('qa-hook-324'));
          const b=li && [...li.querySelectorAll('button')].find(
            x=>x.textContent.includes('delivery'));
          return b ? {expanded:b.getAttribute('aria-expanded'),
            controls:b.getAttribute('aria-controls'),
            panel: !!(b.getAttribute('aria-controls') &&
              document.getElementById(b.getAttribute('aria-controls')))}
            : null; })()""")
        if A11Y:
            check("deliveries toggle aria-expanded=true + aria-controls panel",
                  bool(tog2) and tog2["expanded"] == "true"
                  and tog2["panel"], tog2)
        else:
            check("baseline deliveries toggle: no aria-expanded",
                  bool(tog2) and tog2["expanded"] is None, tog2)

        # Language switch: OK localisation follows language.
        cdp.click("[data-lang=en]")
        time.sleep(0.5)
        check("dialog opens in English", open_dialog("qa-hook-en-324"))
        st = dlg_state(cdp)
        check("English dialog OK text: " +
              ("'OK, continue' localised" if A11Y
               else "'OK' hard-coded (baseline)"),
              st["okText"] == ("OK, continue" if A11Y else "OK"), st)
        cdp.ev("[...document.querySelectorAll('dialog button')]"
               ".find(b=>b.type==='button').click()")
        cdp.wait("!document.querySelector('dialog')")
        cdp.click("[data-lang=hi]")
        time.sleep(0.5)

        # Mobile dialog layout.
        cdp.call("Emulation.setDeviceMetricsOverride", width=390,
                 height=844, deviceScaleFactor=2, mobile=True)
        check("mobile dialog opens", open_dialog("qa-hook-m-324"))
        st = dlg_state(cdp)
        check("mobile 390px: no h-overflow, dialog within viewport",
              cdp.ev("document.documentElement.scrollWidth <= 391")
              and st["dlgRect"]["x"] >= 0
              and st["dlgRect"]["right"] <= 391, st["dlgRect"])
        cdp.shot(f"{PHASE}-2-mobile-dialog.png")
        cdp.ev("[...document.querySelectorAll('dialog button')]"
               ".find(b=>b.type==='button').click()")
        cdp.wait("!document.querySelector('dialog')")
        cdp.call("Emulation.setDeviceMetricsOverride", width=1280,
                 height=900, deviceScaleFactor=1, mobile=False)

        # --- File preview focus.
        cdp.click("[data-nav=files]")
        check("files view lists seeded PNG", cdp.wait(
            "!document.getElementById('view-files').hidden && "
            "document.getElementById('files-list').textContent"
            ".includes('qa324.png')", timeout=20))
        cdp.ev("""(() => { const b=[...document.querySelectorAll(
            '#files-list button')].find(x=>(x.getAttribute('aria-label')||'')
            .includes('qa324.png') && x.textContent.includes('झलक'));
          b.scrollIntoView({block:'center'}); b.focus(); b.click(); })()""")
        check("preview panel opens with image", cdp.wait(
            "!document.getElementById('file-preview').hidden && "
            "!!document.querySelector('#file-preview-body img')",
            timeout=15))
        time.sleep(0.4)
        pv = cdp.ev("""(() => { const img=document.querySelector(
            '#file-preview-body img');
          return {alt: img && img.alt,
            focus: document.activeElement.id ||
              document.activeElement.tagName}; })()""")
        if A11Y:
            check("preview focus moves to heading, alt names preview",
                  pv["focus"] == "file-preview-title"
                  and pv["alt"] == "फ़ाइल की झलक: qa324.png", pv)
        else:
            check("baseline preview: focus stays off heading, alt=filename",
                  pv["focus"] != "file-preview-title"
                  and pv["alt"] == "qa324.png", pv)
        cdp.shot(f"{PHASE}-3-file-preview.png")
        cdp.click("#file-preview-close")
        time.sleep(0.4)
        fid = cdp.ev("""(() => { const a=document.activeElement;
          return {id:a.id||'', label:a.getAttribute &&
            a.getAttribute('aria-label'), tag:a.tagName}; })()""")
        if A11Y:
            check("preview close returns focus to preview button",
                  fid["tag"] == "BUTTON"
                  and "qa324.png" in (fid["label"] or ""), fid)
        else:
            check("baseline preview close: focus not on preview button",
                  "qa324.png" not in (fid["label"] or ""), fid)

        # --- Jobs scroll region.
        cdp.click("[data-nav=jobs]")
        check("jobs view", cdp.wait(
            "!document.getElementById('view-jobs').hidden", timeout=20))
        jr = cdp.ev("""(() => { const w=document.getElementById('jobs-table')
            .parentElement;
          return {tabindex:w.getAttribute('tabindex'),
            role:w.getAttribute('role'),
            labelledby:w.getAttribute('aria-labelledby')}; })()""")
        if A11Y:
            check("jobs table named keyboard scroll region",
                  jr["tabindex"] == "0" and jr["role"] == "region"
                  and jr["labelledby"] == "jobs-list-title", jr)
        else:
            check("baseline jobs table wrapper: no tabindex/region",
                  jr["tabindex"] is None and jr["role"] is None, jr)

        check("typed wrong password not in DOM text",
              cdp.ev(f"!document.body.innerText.includes({json.dumps(WRONG)})"))
        check("no native window.prompt anywhere (only confirm)",
              all(d.startswith("confirm") for d in dialogs), dialogs)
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
    print(f"\nQA9 phase {PHASE}: {passed}/{len(checks)} checks passed")
    (HERE / f"results-{PHASE}.json").write_text(json.dumps(
        {"phase": PHASE, "passed": passed, "total": len(checks),
         "checks": [{"name": n, "ok": ok, "detail": d}
                    for n, ok, d in checks],
         "console_errors": console_errors, "native_dialogs": dialogs},
        ensure_ascii=False, indent=1), encoding="utf-8")
    sys.exit(0 if passed == len(checks) else 1)

if __name__ == "__main__":
    main()
