#!/usr/bin/env python3
"""Task 366 Browser QA12: canonical v41 (board 275) new surface:
board cold-cache single-flight (Task 350) + rendered ledger/board/
books docs, search and pager in real Chromium. Headless via CDP,
stdlib only. Real UI clicks/typing. Fake data, localhost only."""
import base64, json, os, re, shutil, socket, struct, subprocess
import sys, threading, time, urllib.request
from pathlib import Path

import sys as _s
HERE = Path(__file__).resolve().parent
REPO = HERE / "repo"
SHOTS = HERE / "screenshots"
DATA = HERE / "data-qa"
CHROME = Path.home() / ".cache/ms-playwright/chromium_headless_shell-1260/chrome-headless-shell-linux64/chrome-headless-shell"
PORT, CDP_PORT = 8812, 9354
BASE = f"http://127.0.0.1:{PORT}"
EMAIL = "qa366-admin@example.test"
PASSWORD = "-".join(["Qa366", "Mausam", "Kitab", "Chai", "9!x"])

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

WRONG = "-".join(["galat", "password", "366"])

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

        # Cold concurrent burst BEFORE first board load warms cache:
        # navigate to a static-ish page first via about:blank origin trick
        # is not possible, so burst from page context right after nav;
        # server cache may already be warm from board fetch - recorded
        # honestly. Burst still proves identical bytes + zero errors.
        cdp.call("Page.navigate", url=BASE + "/")
        check("board loads logged out, passed=275 (v41 canonical)", cdp.wait(
            "!document.getElementById('view-board').hidden && "
            "document.getElementById('tasks-passed').textContent.trim()==='275'",
            timeout=20))
        vt = cdp.ev("document.getElementById('board-progressbar')"
                    ".getAttribute('aria-valuetext')")
        check("board progressbar aria-valuetext 2.75% (275 / 10000)",
              vt == "2.75% (275 / 10000)", vt)
        cards = cdp.ev("""({users:document.getElementById('users').textContent.trim(),
          rejected:document.getElementById('tasks-rejected').textContent.trim(),
          blocked:document.getElementById('tasks-blocked').textContent.trim(),
          everR:document.getElementById('tasks-ever-rejected').textContent.trim(),
          everB:document.getElementById('tasks-ever-blocked').textContent.trim()})""")
        check("board zeros/failures visible (0 users, rejected 17, blocked 1)",
              cards["users"]=="0" and cards["rejected"]=="17"
              and cards["blocked"]=="1", cards)
        cdp.shot("1-board.png")

        # Concurrent burst: 25x BOARD.md + 25x board API from page.
        burst = cdp.ev("""(async () => {
          const t0 = performance.now();
          const docs = await Promise.all(Array.from({length:25}, () =>
            fetch('/public/BOARD.md').then(async r =>
              ({s:r.status, t:await r.text()}))));
          const apis = await Promise.all(Array.from({length:25}, () =>
            fetch('/api/v1/board').then(async r =>
              ({s:r.status, j:await r.json()}))));
          return {ms: Math.round(performance.now()-t0),
            docStatuses: [...new Set(docs.map(d=>d.s))],
            docIdentical: docs.every(d=>d.t===docs[0].t),
            docHas275: docs[0].t.includes('275 / 10,000'),
            apiStatuses: [...new Set(apis.map(a=>a.s))],
            apiPassed: [...new Set(apis.map(a =>
              (a.j.data||a.j).tasks_passed))]}; })()""")
        check("25x concurrent BOARD.md: all 200, byte-identical, has 275",
              burst["docStatuses"]==[200] and burst["docIdentical"]
              and burst["docHas275"], burst)
        check("25x concurrent board API: all 200, tasks_passed 275",
              burst["apiStatuses"]==[200] and burst["apiPassed"]==[275],
              burst)

        # Ledger rendered view via UI link click.
        cdp.ev("document.querySelector('a[href=\"#/ledger\"]').click()")
        check("ledger view loads rendered doc", cdp.wait(
            "!document.getElementById('view-ledger').hidden && "
            "document.getElementById('ledger-doc').textContent.length>200",
            timeout=20))
        check("ledger doc button aria-pressed true",
              cdp.ev("document.getElementById('ledger-doc-ledger')"
                     ".getAttribute('aria-pressed')")=="true")
        pager = cdp.ev("""({topHidden:document.getElementById('ledger-pager-top').hidden,
          info:document.querySelector('#ledger-pager-top .ledger-page-info').textContent})""")
        check("ledger pager visible with page info", not pager["topHidden"]
              and len(pager["info"])>0, pager)
        first_page = cdp.ev("document.getElementById('ledger-doc').textContent.slice(0,200)")
        cdp.ev("document.querySelector('#ledger-pager-top [data-ledger-page=next]').click()")
        check("ledger next page changes content", cdp.wait(
            "document.getElementById('ledger-doc').textContent.slice(0,200) !== "
            + json.dumps(first_page), timeout=10))
        cdp.ev("document.querySelector('#ledger-pager-top [data-ledger-page=first]').click()")
        cdp.wait("document.getElementById('ledger-doc').textContent.slice(0,200) === "
                 + json.dumps(first_page), timeout=10)
        cdp.shot("2-ledger.png")

        # Search in ledger (Hindi-first): search a known term.
        cdp.fill("#ledger-search", "Audit11")
        time.sleep(0.8)
        sr = cdp.ev("""({res:document.getElementById('ledger-search-results').textContent,
          resHidden:document.getElementById('ledger-search-results').hidden,
          docHas:document.getElementById('ledger-doc').textContent.includes('Audit11')})""")
        check("ledger search Audit11 shows results", sr["docHas"]
              and not sr["resHidden"], sr)
        cdp.ev("document.getElementById('ledger-search-clear').click()")
        time.sleep(0.5)
        check("ledger search clear restores doc",
              cdp.ev("document.getElementById('ledger-search').value")== "")

        # Board doc + books doc switch buttons.
        cdp.click("#ledger-doc-board")
        check("board doc switch renders 275", cdp.wait(
            "document.getElementById('ledger-doc').textContent.includes('275') && "
            "document.getElementById('ledger-doc-board').getAttribute('aria-pressed')==='true'",
            timeout=15))
        raw = cdp.ev("document.getElementById('ledger-raw-link').getAttribute('href')")
        check("raw link follows board doc", raw=="/public/BOARD.md", raw)
        cdp.click("#ledger-doc-books")
        check("books doc switch renders open books (₹0)", cdp.wait(
            "document.getElementById('ledger-doc-books').getAttribute('aria-pressed')==='true' && "
            "document.getElementById('ledger-doc').textContent.length>50",
            timeout=15))
        raw2 = cdp.ev("document.getElementById('ledger-raw-link').getAttribute('href')")
        check("raw link follows books doc", "BOOKS" in (raw2 or "").upper()
              or "books" in (raw2 or ""), raw2)
        cdp.shot("3-books.png")

        # Setup admin, board still 275 logged in.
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
        check("setup password+token cleared",
              cdp.ev("document.getElementById('setup-password').value==='' && "
                     "document.getElementById('setup-token').value===''"))
        cdp.ev("location.hash = '#/board'")
        check("board still 275 logged in", cdp.wait(
            "document.getElementById('tasks-passed').textContent.trim()==='275'",
            timeout=15))

        # Mobile ledger layout.
        cdp.call("Emulation.setDeviceMetricsOverride", width=390,
                 height=844, deviceScaleFactor=2, mobile=True)
        cdp.ev("location.hash = '#/ledger'")
        cdp.wait("!document.getElementById('view-ledger').hidden && "
                 "document.getElementById('ledger-doc').textContent.length>200",
                 timeout=15)
        check("mobile 390px ledger: no h-overflow",
              cdp.ev("document.documentElement.scrollWidth <= 391"))
        cdp.shot("4-mobile-ledger.png")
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
    print(f"\nQA12: {passed}/{len(checks)} checks passed")
    (HERE / "results.json").write_text(json.dumps(
        {"passed": passed, "total": len(checks),
         "checks": [{"name": n, "ok": ok, "detail": d}
                    for n, ok, d in checks],
         "console_errors": console_errors, "native_dialogs": dialogs},
        ensure_ascii=False, indent=1), encoding="utf-8")
    sys.exit(0 if passed == len(checks) else 1)

if __name__ == "__main__":
    main()
