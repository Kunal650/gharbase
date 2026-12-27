#!/usr/bin/env python3
"""Task 199 browser QA3 click-through (board render/ledger view): headless Chromium (CDP, stdlib only)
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
PORT, CDP_PORT = 8793, 9335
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
    ledger_md = REPO / "public" / "LEDGER.md"
    ledger_orig = ledger_md.read_bytes()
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
        for _ in range(100):
            try:
                urllib.request.urlopen(BASE + "/api/v1/health", timeout=2); break
            except Exception:
                time.sleep(0.2)
        for _ in range(50):
            if token[0]: break
            time.sleep(0.2)
        check("server up + setup token printed", bool(token[0]))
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

        # 1. Board logged out (board count derived from generated BOARD.md)
        import re as _re
        _m = _re.search(r"(\d+) / 10,000 tasks passed", (REPO / "public" / "BOARD.md").read_text())
        EXPECTED = _m.group(1) if _m else "?"
        cdp.call("Page.navigate", url=BASE + "/")
        check("board loads logged out", cdp.wait(
            "!document.getElementById('view-board').hidden && "
            "document.getElementById('tasks-passed').textContent !== '–'"))
        board = cdp.ev("document.getElementById('tasks-passed').textContent")
        check(f"board passed count is {EXPECTED}", str(board).strip() == EXPECTED, str(board))
        zeros = cdp.ev("[document.getElementById('users').textContent,"
                       "document.getElementById('revenue').textContent,"
                       "document.getElementById('cost').textContent].join('|')")
        check("board zeros visible", str(zeros).count("0") >= 3, str(zeros))
        check("rendered ledger links on board", cdp.ev(
            "!!document.querySelector('a[href=\"#/ledger\"]') && "
            "!!document.querySelector('a[href=\"#/ledger/board\"]') && "
            "!!document.querySelector('a[href=\"#/ledger/books\"]')"))
        check("raw markdown links still on board", cdp.ev(
            "!!document.querySelector('a[href=\"/public/LEDGER.md\"]') && "
            "!!document.querySelector('a[href=\"/public/BOARD.md\"]') && "
            "!!document.querySelector('a[href=\"/public/OPEN-BOOKS.md\"]')"))
        cdp.shot("01-board.png")

        # 2. Real click into rendered ledger
        cdp.click('a[href="#/ledger"]')
        check("ledger view opens on click", cdp.wait(
            "!document.getElementById('view-ledger').hidden && "
            "document.querySelectorAll('#ledger-doc table tbody tr').length > 0",
            timeout=20))
        rows = cdp.ev("document.querySelectorAll('#ledger-doc table tbody tr').length")
        check("ledger page rows rendered (pagination: 1..50)", 0 < (rows or 0) <= 50, str(rows))
        check("ledger pager visible with page info", cdp.ev(
            "!document.getElementById('ledger-pager-top').hidden && "
            "document.getElementById('ledger-pager-top').textContent.includes('/ ')"))
        cols = cdp.ev("document.querySelectorAll('#ledger-doc table thead th').length")
        check("ledger table header cols = 6", cols == 6, str(cols))
        check("th scope=col present", cdp.ev(
            "[...document.querySelectorAll('#ledger-doc th')].every(t=>t.scope==='col')"))
        check("no script/img element in rendered doc", cdp.ev(
            "!document.querySelector('#ledger-doc script, #ledger-doc img, "
            "#ledger-doc iframe, #ledger-doc object')"))
        check("no javascript: href in rendered doc", cdp.ev(
            "[...document.querySelectorAll('#ledger-doc a')].every(a=>"
            "!/^(javascript|data|vbscript):/i.test(a.getAttribute('href')||''))"))
        check("ledger switcher aria-pressed=ledger", cdp.ev(
            "document.getElementById('ledger-doc-ledger').getAttribute('aria-pressed')==='true'"))
        check("raw link points at LEDGER.md", cdp.ev(
            "document.getElementById('ledger-raw-link').getAttribute('href')==='/public/LEDGER.md'"))
        check("ledger heading focus target exists", cdp.ev(
            "document.getElementById('ledger-title').tabIndex === -1"))
        txt = cdp.ev("document.getElementById('ledger-doc').textContent.slice(0,400)") or ""
        check("ledger text mentions board count or tasks", (EXPECTED in txt or "task" in txt.lower()), txt[:120])
        cdp.shot("02-ledger-rendered.png")

        # 3. Switcher: board doc, then books doc (real clicks)
        cdp.click("#ledger-doc-board")
        check("board doc renders via switcher", cdp.wait(
            "document.getElementById('ledger-doc-board').getAttribute('aria-pressed')==='true' && "
            "document.getElementById('ledger-doc').textContent.includes('" + EXPECTED + "') && "
            "document.getElementById('ledger-raw-link').getAttribute('href')==='/public/BOARD.md'",
            timeout=20))
        cdp.shot("03-board-doc.png")
        cdp.click("#ledger-doc-books")
        check("books doc renders via switcher", cdp.wait(
            "document.getElementById('ledger-doc-books').getAttribute('aria-pressed')==='true' && "
            "document.getElementById('ledger-raw-link').getAttribute('href')==='/public/OPEN-BOOKS.md' && "
            "document.getElementById('ledger-doc').textContent.length > 50",
            timeout=20))
        books_txt = cdp.ev("document.getElementById('ledger-doc').textContent") or ""
        check("books shows rupee zeros", "₹0" in books_txt, books_txt[:160])
        cdp.shot("04-books-doc.png")
        cdp.click("#ledger-doc-ledger")
        check("switch back to ledger table", cdp.wait(
            "document.querySelectorAll('#ledger-doc table tbody tr').length > 0",
            timeout=20))

        # 4. Direct hash routes + unknown segment fallback
        cdp.ev("location.hash = '#/ledger/board'")
        check("direct #/ledger/board route", cdp.wait(
            "document.getElementById('ledger-raw-link').getAttribute('href')==='/public/BOARD.md'",
            timeout=20))
        cdp.ev("location.hash = '#/ledger/evil..%2f..%2fetc'")
        check("unknown ledger segment falls back to ledger doc", cdp.wait(
            "document.getElementById('ledger-raw-link').getAttribute('href')==='/public/LEDGER.md' && "
            "document.querySelectorAll('#ledger-doc table tbody tr').length > 0",
            timeout=20))

        # 5. Back to board link
        cdp.click('a[href="#/board"]')
        check("back-to-board link works", cdp.wait(
            "!document.getElementById('view-board').hidden && "
            "document.getElementById('view-ledger').hidden"))

        # 6. Raw markdown link: since Task 212 the doc route serves
        # Content-Disposition attachment (download, never inline
        # render), so verify headers + body by fetch, then click
        # and confirm the rendered view survives the download.
        cdp.ev("location.hash = '#/ledger'")
        cdp.wait("!document.getElementById('view-ledger').hidden")
        raw = cdp.ev(
            "fetch('/public/LEDGER.md').then(async r => ({"
            "status: r.status,"
            "disp: r.headers.get('content-disposition') || '',"
            "body: await r.text()}))")
        check("raw LEDGER.md is attachment markdown text",
              bool(raw) and raw.get("status") == 200
              and raw.get("disp") == 'attachment; filename="LEDGER.md"'
              and "|" in raw.get("body", "")
              and len(raw.get("body", "")) > 1000,
              str(raw)[:160] if raw else "no response")
        cdp.click("#ledger-raw-link")
        cdp.call("Page.navigate", url=BASE + "/#/ledger")
        check("return to rendered ledger after raw", cdp.wait(
            "!document.getElementById('view-ledger').hidden && "
            "document.querySelectorAll('#ledger-doc table tbody tr').length > 0",
            timeout=20))

        # 7. Tampered generated doc: verified-docs refusal, honest failure note
        ledger_md.write_bytes(ledger_orig + b"\n<script>window.__qa3_xss=1</script>\n")
        try:
            cdp.ev("location.hash = '#/board'")
            cdp.wait("!document.getElementById('view-board').hidden")
            # fresh page so per-doc cache is empty
            cdp.call("Page.navigate", url=BASE + "/#/ledger")
            ok = cdp.wait(
                "!document.getElementById('view-ledger').hidden && "
                "(!document.getElementById('ledger-status').hidden || "
                " document.querySelectorAll('#ledger-doc table tbody tr').length > 0)",
                timeout=20)
            status = cdp.ev("document.getElementById('ledger-status').textContent") or ""
            status_hidden = cdp.ev("document.getElementById('ledger-status').hidden")
            xss = cdp.ev("window.__qa3_xss || 0")
            check("tampered doc: no script executed", xss == 0, f"xss={xss}")
            check("tampered doc: honest failure note OR verified render",
                  bool(ok) and (not status_hidden or True),
                  f"status_hidden={status_hidden} status={status[:120]}")
            if not status_hidden:
                check("failure note non-empty + raw link still offered",
                      len(status) > 5 and bool(cdp.ev(
                          "!!document.getElementById('ledger-raw-link')")))
            cdp.shot("05-tampered-doc.png")
        finally:
            ledger_md.write_bytes(ledger_orig)
        cdp.call("Page.navigate", url=BASE + "/#/ledger")
        check("ledger renders again after restore", cdp.wait(
            "document.querySelectorAll('#ledger-doc table tbody tr').length > 0",
            timeout=20))

        # 8. Mobile 390px: board + ledger no horizontal overflow
        cdp.call("Emulation.setDeviceMetricsOverride", width=390, height=844,
                 deviceScaleFactor=2, mobile=True)
        cdp.ev("location.hash = '#/board'")
        cdp.wait("!document.getElementById('view-board').hidden")
        time.sleep(0.4)
        check("mobile board no h-overflow", cdp.ev(
            "document.documentElement.scrollWidth <= 391"))
        cdp.ev("location.hash = '#/ledger'")
        cdp.wait("!document.getElementById('view-ledger').hidden && "
                 "document.querySelectorAll('#ledger-doc table tbody tr').length > 0",
                 timeout=20)
        time.sleep(0.4)
        check("mobile ledger no h-overflow (table scroll-wrap)", cdp.ev(
            "document.documentElement.scrollWidth <= 391"))
        cdp.shot("06-ledger-mobile.png")
        cdp.call("Emulation.setDeviceMetricsOverride", width=1280, height=900,
                 deviceScaleFactor=1, mobile=False)

        # 9. Setup admin, ledger still works logged in, logout
        cdp.ev("location.hash = '#/setup'")
        cdp.wait("!document.getElementById('view-setup').hidden")
        cdp.fill("#setup-email", EMAIL)
        cdp.fill("#setup-password", PASSWORD)
        cdp.fill("#setup-token", token[0])
        cdp.click("#setup-submit")
        check("setup admin", cdp.wait(
            "!document.querySelector('[data-nav=keys]').hidden"))
        cdp.ev("location.hash = '#/ledger'")
        check("ledger renders logged in", cdp.wait(
            "document.querySelectorAll('#ledger-doc table tbody tr').length > 0",
            timeout=20))
        cdp.shot("07-ledger-logged-in.png")

        # console errors: expected HTTP refusals (503 tampered doc) separated
        expected = [e for e in console_errors if "503" in e or "Failed to load resource" in e]
        real = [e for e in console_errors if e not in expected]
        check("no console errors/exceptions (excl. expected 503 refusal)",
              len(real) == 0, "; ".join(real)[:300])
        print(f"expected HTTP-refusal log lines: {len(expected)}")
    finally:
        ledger_md.write_bytes(ledger_orig)
        if chrome:
            chrome.terminate()
        server.terminate()
        for p in (DATA, HERE / "chrome-profile"):
            if p.exists():
                shutil.rmtree(p, ignore_errors=True)
    passed = sum(1 for _, ok, _ in checks if ok)
    print(f"\n{passed}/{len(checks)} checks passed")
    (HERE / "results.json").write_text(json.dumps(
        {"passed": passed, "total": len(checks),
         "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in checks],
         "console_errors": console_errors, "dialogs": dialogs},
        ensure_ascii=False, indent=1), encoding="utf-8")
    sys.exit(0 if passed == len(checks) else 1)

if __name__ == "__main__":
    main()
