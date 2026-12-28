#!/usr/bin/env python3
"""Task 385 Browser QA14: canonical v43 (board 288) new surface:
Audit11 Lows canonical - Devanagari admin password step-up via
X-Admin-Password-B64 header (backup download dialog), text
active-HTML + PDF auto-action upload refusal in Chromium.
Headless via CDP, stdlib only. Real UI clicks/typing.
Fake data, localhost only."""
import base64, json, os, re, shutil, socket, struct, subprocess
import sys, threading, time, urllib.request
from pathlib import Path

import sys as _s
HERE = Path(__file__).resolve().parent
REPO = HERE / "repo"
SHOTS = HERE / "screenshots"
DATA = HERE / "data-qa"
CHROME = Path.home() / ".cache/ms-playwright/chromium_headless_shell-1260/chrome-headless-shell-linux64/chrome-headless-shell"
PORT, CDP_PORT = 8814, 9356
BASE = f"http://127.0.0.1:{PORT}"
EMAIL = "qa385-admin@example.test"
PASSWORD = "-".join(['किताब', 'घर', 'ताला', '385', 'मजबूत', 'चाबी'])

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

WRONG = "-".join(["galat", "password", "385"])

def err_text(cdp):
    return cdp.ev("document.getElementById('error-box').hidden ? '' : "
                  "document.getElementById('error-box').textContent")

def clear_err(cdp):
    cdp.ev("document.getElementById('error-box').textContent='';"
           "document.getElementById('error-box').hidden=true")

def wait_dialog(cdp):
    return cdp.wait("!!document.querySelector('dialog[open] "
                    "input[type=password]')", timeout=10)

def dialog_submit(cdp, pw):
    cdp.fill("dialog input", pw)
    cdp.ev("document.querySelector('dialog button[type=submit]').click()")

def dialog_cancel(cdp):
    cdp.ev("[...document.querySelectorAll('dialog button')]"
           ".find(b=>b.type==='button').click()")
    return cdp.wait("!document.querySelector('dialog')")

def click_backup_download(cdp):
    return cdp.ev("""(() => { const li=[...document.querySelectorAll(
        '#backup-list li')].find(x=>x.textContent.includes('.zip'));
      if(!li) return false;
      const b=li.querySelectorAll('button')[0];
      b.scrollIntoView({block:'center'}); b.focus(); b.click();
      return true; })()""")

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
        check("board loads logged out, passed=288 (v43 canonical)", cdp.wait(
            "!document.getElementById('view-board').hidden && "
            "document.getElementById('tasks-passed').textContent.trim()==='288'",
            timeout=60))
        vt = cdp.ev("document.getElementById('board-progressbar')"
                    ".getAttribute('aria-valuetext')")
        check("board progressbar aria-valuetext 2.88% (288 / 10000)",
              vt == "2.88% (288 / 10000)", vt)
        cards = cdp.ev("""({users:document.getElementById('users').textContent.trim(),
          rejected:document.getElementById('tasks-rejected').textContent.trim(),
          blocked:document.getElementById('tasks-blocked').textContent.trim()})""")
        check("board zeros/failures visible (0 users, rejected 17, blocked 1)",
              cards["users"]=="0" and cards["rejected"]=="17"
              and cards["blocked"]=="1", cards)
        cdp.shot("1-board.png")

        # Setup admin via UI with a Devanagari passphrase (Audit11 L3:
        # header step-up used to be impossible for such passwords).
        cdp.ev("location.hash = '#/setup'")
        cdp.wait("!document.getElementById('view-setup').hidden")
        cdp.fill("#setup-email", EMAIL)
        cdp.fill("#setup-password", PASSWORD)
        cdp.fill("#setup-token", token[0])
        cdp.click("#setup-submit")
        check("setup with Devanagari password creates admin + logs in",
              cdp.wait(
            "!document.getElementById('logout-btn').hidden && "
            f"document.getElementById('user-label').textContent.includes({json.dumps(EMAIL)})",
            timeout=20), err_text(cdp))
        check("setup password+token cleared",
              cdp.ev("document.getElementById('setup-password').value==='' && "
                     "document.getElementById('setup-token').value===''"))

        # Backup create via UI.
        cdp.click("[data-nav=backup]")
        check("backup view loads", cdp.wait(
            "!document.getElementById('view-backup').hidden", timeout=15))
        cdp.click("#backup-create-btn")
        check("backup created via UI + listed", cdp.wait(
            "document.querySelectorAll('#backup-list li').length>=1",
            timeout=20), err_text(cdp))
        cdp.ev("window.__dlSize=-1; const orig=URL.createObjectURL.bind(URL);"
               "URL.createObjectURL=(b)=>{window.__dlSize=b.size;return orig(b);}")

        # Download: confirm (auto-accepted) + masked step-up dialog.
        check("backup download clicked", click_backup_download(cdp))
        check("download opens masked step-up dialog", wait_dialog(cdp))
        cdp.shot("2-download-dialog.png")
        check("cancel download: no blob", dialog_cancel(cdp)
              and cdp.ev("window.__dlSize===-1"))

        # Wrong password refused, no blob, no login bounce.
        click_backup_download(cdp)
        check("download reopens for wrong pw", wait_dialog(cdp))
        clear_err(cdp); dialog_submit(cdp, WRONG)
        time.sleep(1.5)
        st = cdp.ev("({dl:window.__dlSize, hash:location.hash})")
        check("wrong step-up refused, no blob, no bounce",
              st["dl"]==-1 and "login" not in st["hash"], st)

        # Correct Devanagari password: B64 header carries it, blob lands.
        cdp.ev("location.hash = '#/backup'")
        cdp.wait("!document.getElementById('view-backup').hidden && "
                 "document.querySelectorAll('#backup-list li').length>=1",
                 timeout=15)
        cdp.ev("window.__dlSize=-1")
        click_backup_download(cdp)
        check("download reopens for Devanagari pw", wait_dialog(cdp))
        dialog_submit(cdp, PASSWORD)
        check("Devanagari step-up downloads backup blob (B64 header)",
              cdp.wait("window.__dlSize>1000", timeout=15),
              cdp.ev("window.__dlSize"))
        cdp.shot("3-downloaded.png")

        # Mechanism proof in page context: plain header cannot even be
        # constructed by fetch for Devanagari; B64 form returns 200.
        mech = cdp.ev("""(async () => {
          const name = document.querySelector('#backup-list li')
            .textContent.match(/[\\w.-]+\\.zip/)[0];
          const url = '/api/v1/backup/' + encodeURIComponent(name)
            + '/download';
          const out = {name};
          try {
            const r = await fetch(url, {headers:
              {'X-Admin-Password': PW_PLACEHOLDER}});
            out.plain = r.status;
          } catch (e) { out.plain = 'threw:' + e.name; }
          const r2 = await fetch(url, {headers:
            {'X-Admin-Password-B64': passwordHeaderB64(PW_PLACEHOLDER)}});
          out.b64 = r2.status;
          out.b64bytes = (await r2.blob()).size;
          const r3 = await fetch(url, {headers:
            {'X-Admin-Password-B64': '!!!not-base64!!!'}});
          out.malformed = r3.status;
          return out; })()""".replace("PW_PLACEHOLDER",
                                      json.dumps(PASSWORD)))
        check("plain Devanagari header unconstructable in fetch",
              str(mech["plain"]).startswith("threw"), mech)
        check("B64 header download 200 with bytes",
              mech["b64"]==200 and mech["b64bytes"]>1000, mech)
        check("malformed B64 header refused (401 shape)",
              mech["malformed"] in (400,401,403), mech)

        # Audit11 data L4: text active-HTML upload refused via UI;
        # legit markdown allowed. Data L2: PDF auto-action refused.
        bad_md = HERE / "qa385-bad.md"; js_md = HERE / "qa385-js.md"
        ok_md = HERE / "qa385-ok.md"; bad_pdf = HERE / "qa385-bad.pdf"
        bad_md.write_bytes(
            b'<iframe src="https://evil.example"></iframe>\n')
        js_md.write_bytes(b'[x](javascript:alert(1))\n')
        ok_md.write_bytes(
            "# Namaste\n[site](https://example.com) aur "
            "<details>text</details>\n".encode())
        bad_pdf.write_bytes(
            b"%PDF-1.7\n1 0 obj\n<</AA<</O<</S/URI"
            b"/URI(http://x)>> >> >>\nendobj\n%%EOF\n")
        cdp.ev("location.hash = '#/files'")
        check("files view loads", cdp.wait(
            "!document.getElementById('view-files').hidden", timeout=15))
        def set_file(path):
            doc = cdp.call("DOM.getDocument")["root"]["nodeId"]
            node = cdp.call("DOM.querySelector", nodeId=doc,
                            selector="#upload-file")["nodeId"]
            cdp.call("DOM.setFileInputFiles", nodeId=node,
                     files=[str(path)])
        def upload_refused(path, label):
            clear_err(cdp); set_file(path); cdp.click("#upload-submit")
            ok = cdp.wait(
                "!document.getElementById('error-box').hidden && "
                "document.getElementById('error-box').textContent.length>0",
                timeout=15)
            time.sleep(0.5)
            listed = cdp.ev("document.getElementById('files-list')"
                            f".textContent.includes({json.dumps(path.stem)})")
            return check(label, ok and not listed, err_text(cdp))
        upload_refused(bad_md, "iframe markdown refused, not listed")
        cdp.shot("4-upload-refused.png")
        upload_refused(js_md, "javascript: link markdown refused")
        upload_refused(bad_pdf, "PDF /AA auto-action refused, not listed")
        set_file(ok_md); cdp.click("#upload-submit")
        check("legit markdown uploaded + listed", cdp.wait(
            "document.getElementById('files-list').textContent"
            ".includes('qa385-ok')", timeout=15), err_text(cdp))
        for p in (bad_md, js_md, ok_md, bad_pdf):
            p.unlink(missing_ok=True)

        # Mobile files layout.
        cdp.call("Emulation.setDeviceMetricsOverride", width=390,
                 height=844, deviceScaleFactor=2, mobile=True)
        cdp.wait("!document.getElementById('view-files').hidden",
                 timeout=15)
        check("mobile 390px files: no h-overflow",
              cdp.ev("document.documentElement.scrollWidth <= 391"))
        cdp.shot("5-mobile-files.png")
        cdp.call("Emulation.setDeviceMetricsOverride", width=1280,
                 height=900, deviceScaleFactor=1, mobile=False)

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
    print(f"\nQA14: {passed}/{len(checks)} checks passed")
    (HERE / "results.json").write_text(json.dumps(
        {"passed": passed, "total": len(checks),
         "checks": [{"name": n, "ok": ok, "detail": d}
                    for n, ok, d in checks],
         "console_errors": console_errors, "native_dialogs": dialogs},
        ensure_ascii=False, indent=1), encoding="utf-8")
    sys.exit(0 if passed == len(checks) else 1)

if __name__ == "__main__":
    main()
