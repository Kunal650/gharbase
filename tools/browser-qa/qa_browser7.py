#!/usr/bin/env python3
"""Task 296 Browser QA7: Audit8 extended step-up sites, canonical v32
(board 230). Headless Chromium via CDP, stdlib only, against ./repo.
Real UI clicks/typing for webhook create/edit/enable, backup
download, backup restore-upload. Permission-widening has no dashboard UI. Fake data, localhost only, nothing pushed/spent."""
import base64, json, os, re, shutil, socket, struct, subprocess
import sys, threading, time, urllib.request
from pathlib import Path

PHASE = "v32"
HERE = Path(__file__).resolve().parent
REPO = HERE / "repo"
SHOTS = HERE / "screenshots"
DATA = HERE / f"data-qa-{PHASE}"
CHROME = Path.home() / ".cache/ms-playwright/chromium_headless_shell-1260/chrome-headless-shell-linux64/chrome-headless-shell"
PORT, CDP_PORT = 8798, 9340
BASE = f"http://127.0.0.1:{PORT}"
EMAIL = "qa296-admin@example.test"
PASSWORD = "-".join(['Qa7!Fake', 'Str0ng', '296'])  # fake QA-only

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

ADMIN2 = "qa296-admin2@example.test"
MEMBER = "qa296-member@example.test"
OTHER_PW = "Qa280-Other-Pass-9!"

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
        profile = HERE / "chrome-profile-v32"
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
        for domain in ("Page", "Runtime", "Log", "DOM"):
            cdp.call(f"{domain}.enable")
        cdp.call("Emulation.setDeviceMetricsOverride", width=1280,
                 height=900, deviceScaleFactor=1, mobile=False)
        cdp.call("Page.navigate", url=BASE + "/")
        check("board loads logged out, passed=230 (v32)", cdp.wait(
            "!document.getElementById('view-board').hidden && "
            "document.getElementById('tasks-passed').textContent.trim()==='230'"))
        cdp.ev("location.hash = '#/setup'")
        cdp.wait("!document.getElementById('view-setup').hidden")
        cdp.fill("#setup-email", EMAIL)
        cdp.fill("#setup-password", PASSWORD)
        cdp.fill("#setup-token", token[0])
        cdp.click("#setup-submit")
        check("setup creates admin + logs in", cdp.wait(
            "!document.getElementById('logout-btn').hidden && "
            f"document.getElementById('user-label').textContent.includes({json.dumps(EMAIL)})"))
        check("setup password+token cleared after submit",
              cdp.ev("document.getElementById('setup-password').value==='' && "
                     "document.getElementById('setup-token').value===''"))

        # Site 1: webhook create (Audit8 M1) — cancel, wrong, correct.
        cdp.click("[data-nav=webhooks]")
        check("webhooks view", cdp.wait(
            "!document.getElementById('view-webhooks').hidden", timeout=20))
        def fill_hook(name):
            cdp.fill("#webhook-name", name)
            cdp.fill("#webhook-url", "https://hooks.example.com/gharbase")
            cdp.ev("document.getElementById('webhook-enabled').checked=false")
            cdp.click("#webhook-submit")
        fill_hook("qa-hook-296")
        expect_masked(cdp, "site1 webhook-create")
        cdp.shot("1-webhook-create-dialog.png")
        check("site1 cancel removes dialog, no webhook created",
              cancel_dialog(cdp) and cdp.ev(
                  "!document.getElementById('webhooks-list').textContent"
                  ".includes('qa-hook-296')"))
        fill_hook("qa-hook-296")
        expect_masked(cdp, "site1 webhook-create wrong-pw")
        submit_dialog(cdp, "galat-password-296")
        time.sleep(1.2)
        check("site1 wrong step-up refused, no webhook created",
              cdp.ev("!document.getElementById('webhooks-list').textContent"
                     ".includes('qa-hook-296')"), cdp.ev("location.hash"))
        cdp.ev("location.hash = '#/webhooks'")
        check("session alive after wrong step-up (webhooks reload)", cdp.wait(
            "!document.getElementById('view-webhooks').hidden", timeout=15))
        fill_hook("qa-hook-296")
        expect_masked(cdp, "site1 webhook-create correct")
        submit_dialog(cdp, PASSWORD)
        check("site1 correct step-up creates webhook + secret reveal", cdp.wait(
            "!document.getElementById('webhook-secret-reveal').hidden && "
            "document.getElementById('webhook-secret-raw').value.length>10 && "
            "document.getElementById('webhooks-list').textContent"
            ".includes('qa-hook-296')", timeout=15))
        cdp.click("#webhook-secret-hide-btn")
        check("webhook secret cleared on hide", cdp.ev(
            "document.getElementById('webhook-secret-raw').value===''"))

        # Site 2: webhook edit (form always sends events/tables/fields).
        check("site2 edit clicked",
              click_in_item(cdp, "webhooks-list", "qa-hook-296", 0))
        cdp.wait("document.getElementById('webhook-name').value==='qa-hook-296'")
        cdp.fill("#webhook-name", "qa-hook-296b")
        cdp.click("#webhook-submit")
        expect_masked(cdp, "site2 webhook-edit")
        submit_dialog(cdp, PASSWORD)
        check("site2 edit saved with step-up", cdp.wait(
            "document.getElementById('webhooks-list').textContent"
            ".includes('qa-hook-296b')", timeout=15))

        # Site 3: webhook enable (step-up) then disable (free, confirm only).
        check("site3 enable clicked",
              click_in_item(cdp, "webhooks-list", "qa-hook-296b", 1))
        expect_masked(cdp, "site3 webhook-enable")
        check("site3 cancel leaves webhook disabled",
              cancel_dialog(cdp) and cdp.ev(
                  "(() => { const li=[...document.querySelectorAll("
                  "'#webhooks-list li')].find(x=>x.textContent"
                  ".includes('qa-hook-296b')); return !!li && "
                  "li.querySelectorAll('button')[1].textContent"
                  ".includes('चालू'); })()"))
        click_in_item(cdp, "webhooks-list", "qa-hook-296b", 1)
        expect_masked(cdp, "site3 webhook-enable correct")
        submit_dialog(cdp, PASSWORD)
        check("site3 webhook enabled", cdp.wait(
            "(() => { const li=[...document.querySelectorAll("
            "'#webhooks-list li')].find(x=>x.textContent"
            ".includes('qa-hook-296b')); return !!li && "
            "li.querySelectorAll('button')[1].textContent"
            ".includes('बंद'); })()", timeout=15))
        click_in_item(cdp, "webhooks-list", "qa-hook-296b", 1)
        time.sleep(1.2)
        check("disable is free: no masked dialog, webhook disabled",
              cdp.ev("!document.querySelector('dialog')") and cdp.wait(
                  "(() => { const li=[...document.querySelectorAll("
                  "'#webhooks-list li')].find(x=>x.textContent"
                  ".includes('qa-hook-296b')); return !!li && "
                  "li.querySelectorAll('button')[1].textContent"
                  ".includes('चालू'); })()", timeout=15))

        # Site 4: backup download (confirm + masked step-up, header).
        cdp.click("[data-nav=backup]")
        check("backup view", cdp.wait(
            "!document.getElementById('view-backup').hidden", timeout=20))
        cdp.click("#backup-create-btn")
        check("backup created via UI + listed", cdp.wait(
            "document.querySelectorAll('#backup-list li').length>=1",
            timeout=20))
        backup_files = sorted(DATA.rglob("*.zip"))
        check("backup zip exists on disk for restore site",
              len(backup_files) >= 1, [str(p) for p in backup_files][:3])
        cdp.ev("window.__dlSize=-1; const orig=URL.createObjectURL.bind(URL);"
               "URL.createObjectURL=(b)=>{window.__dlSize=b.size;return orig(b);}")
        check("site4 download clicked",
              click_in_item(cdp, "backup-list", ".zip", 0))
        expect_masked(cdp, "site4 backup-download")
        cdp.shot("2-backup-download-dialog.png")
        check("site4 cancel: no download blob",
              cancel_dialog(cdp) and cdp.ev("window.__dlSize===-1"))
        click_in_item(cdp, "backup-list", ".zip", 0)
        expect_masked(cdp, "site4 backup-download wrong-pw")
        submit_dialog(cdp, "galat-password-296")
        time.sleep(1.2)
        check("site4 wrong step-up refused, no download blob",
              cdp.ev("window.__dlSize===-1"), cdp.ev("location.hash"))
        cdp.ev("location.hash = '#/backup'")
        check("session alive, backup list reloads", cdp.wait(
            "!document.getElementById('view-backup').hidden && "
            "document.querySelectorAll('#backup-list li').length>=1",
            timeout=15))
        cdp.ev("window.__dlSize=-1; const orig2=URL.createObjectURL.bind(URL);"
               "URL.createObjectURL=(b)=>{window.__dlSize=b.size;return orig2(b);}")
        click_in_item(cdp, "backup-list", ".zip", 0)
        expect_masked(cdp, "site4 backup-download correct")
        submit_dialog(cdp, PASSWORD)
        check("site4 correct step-up downloads backup blob", cdp.wait(
            "window.__dlSize>1000", timeout=15),
            cdp.ev("window.__dlSize"))

        # Site 5: backup restore-upload (verify free, restore step-up).
        doc = cdp.call("DOM.getDocument")
        node = cdp.call("DOM.querySelector", nodeId=doc["root"]["nodeId"],
                        selector="#restore-file")
        cdp.call("DOM.setFileInputFiles", nodeId=node["nodeId"],
                 files=[str(backup_files[-1])])
        cdp.click("#restore-verify-btn")
        check("restore verify passes (no step-up for verify)", cdp.wait(
            "document.getElementById('restore-summary').textContent"
            ".includes('जाँच ठीक है') && !document.querySelector('dialog')",
            timeout=20))
        cdp.fill("#restore-confirm", "RESTORE")
        cdp.click("#restore-btn")
        expect_masked(cdp, "site5 backup-restore")
        cdp.shot("3-backup-restore-dialog.png")
        check("site5 cancel: still logged in, no restore",
              cancel_dialog(cdp) and cdp.ev(
                  "!document.getElementById('logout-btn').hidden"))
        cdp.click("#restore-btn")
        expect_masked(cdp, "site5 backup-restore wrong-pw")
        submit_dialog(cdp, "galat-password-296")
        time.sleep(1.2)
        check("site5 wrong step-up refused (session not restored away)",
              cdp.ev("!!document.getElementById('user-label')"),
              cdp.ev("location.hash"))
        cdp.ev("location.hash = '#/backup'")
        cdp.wait("!document.getElementById('view-backup').hidden", timeout=15)
        # Re-verify in case the 401 bounce cleared verified state.
        if not cdp.ev("document.getElementById('restore-summary')"
                      ".textContent.includes('जाँच ठीक है')"):
            doc = cdp.call("DOM.getDocument")
            node = cdp.call("DOM.querySelector", nodeId=doc["root"]["nodeId"],
                            selector="#restore-file")
            cdp.call("DOM.setFileInputFiles", nodeId=node["nodeId"],
                     files=[str(backup_files[-1])])
            cdp.click("#restore-verify-btn")
            cdp.wait("document.getElementById('restore-summary').textContent"
                     ".includes('जाँच ठीक है')", timeout=20)
        if cdp.ev("document.getElementById('restore-confirm').value") != "RESTORE":
            cdp.fill("#restore-confirm", "RESTORE")
        cdp.click("#restore-btn")
        expect_masked(cdp, "site5 backup-restore correct")
        submit_dialog(cdp, PASSWORD)
        check("site5 correct step-up restores + logs out to login", cdp.wait(
            "location.hash==='#/login' && "
            "document.getElementById('logout-btn').hidden", timeout=20))
        cdp.wait("!document.getElementById('view-login').hidden")
        cdp.fill("#login-email", EMAIL)
        cdp.fill("#login-password", PASSWORD)
        cdp.click("#login-submit")
        check("login again after restore (backup admin intact)", cdp.wait(
            "!document.getElementById('logout-btn').hidden && "
            f"document.getElementById('user-label').textContent.includes({json.dumps(EMAIL)})",
            timeout=15))
        check("typed wrong password not in DOM text",
              cdp.ev("!document.body.innerText"
                     ".includes('galat-password-296')"))
        check("no native window.prompt anywhere (only confirm)",
              all(d.startswith("confirm") for d in dialogs), dialogs)

        # Mobile: enable dialog opens, no h-overflow, cancel.
        cdp.ev("location.hash = '#/webhooks'")
        cdp.wait("!document.getElementById('view-webhooks').hidden && "
                 "document.getElementById('webhooks-list').textContent"
                 ".includes('qa-hook-296b')", timeout=15)
        cdp.call("Emulation.setDeviceMetricsOverride", width=390,
                 height=844, deviceScaleFactor=2, mobile=True)
        click_in_item(cdp, "webhooks-list", "qa-hook-296b", 1)
        check("mobile masked dialog, no h-overflow",
              cdp.wait("!!document.querySelector('dialog[open] "
                       "input[type=password]')")
              and cdp.ev("document.documentElement.scrollWidth <= 391"))
        cdp.shot("4-mobile-dialog.png")
        cancel_dialog(cdp)

        real = [e for e in console_errors
                if "Failed to load resource" not in e]
        check("no console errors/exceptions", len(real) == 0,
              "; ".join(real)[:300])
    finally:
        if chrome:
            chrome.terminate()
        server.terminate()
        for p in (DATA, HERE / "chrome-profile-v32"):
            if p.exists():
                shutil.rmtree(p, ignore_errors=True)
    passed = sum(1 for _, ok, _ in checks if ok)
    print(f"\nQA7 v32: {passed}/{len(checks)} checks passed")
    (HERE / "results.json").write_text(json.dumps(
        {"passed": passed, "total": len(checks),
         "checks": [{"name": n, "ok": ok, "detail": d}
                    for n, ok, d in checks],
         "console_errors": console_errors, "native_dialogs": dialogs},
        ensure_ascii=False, indent=1), encoding="utf-8")
    sys.exit(0 if passed == len(checks) else 1)

if __name__ == "__main__":
    main()
