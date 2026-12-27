#!/usr/bin/env python3
"""Task 239 browser QA4: board search / ever-counts / pagination.

Headless Chromium (CDP, stdlib only) against ./repo (canonical v25 copy).
Phase A = pristine v25 (ever-counts + pagination; search absent, recorded).
Phase B = v25 + Task 232 search 3-way-merged in (merge preview for v26):
search click/typing + ever-counts/pagination regression.
Real mouse clicks + typing, screenshots, console/exception capture.
Fake/no data, localhost only, nothing pushed/spent."""
import base64, json, os, re, shutil, socket, struct, subprocess
import sys, threading, time, urllib.request
from pathlib import Path

PHASE = sys.argv[1] if len(sys.argv) > 1 else "a"
HERE = Path(__file__).resolve().parent
REPO = HERE / "repo"
SHOTS = HERE / "screenshots"
DATA = HERE / f"data-qa-{PHASE}"
CHROME = Path.home() / ".cache/ms-playwright/chromium_headless_shell-1260/chrome-headless-shell-linux64/chrome-headless-shell"
PORT, CDP_PORT = 8794, 9336
BASE = f"http://127.0.0.1:{PORT}"

checks, console_errors, dialogs = [], [], []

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

    def type_into(self, selector, text):
        self.click(selector)
        self.ev(f"document.querySelector({json.dumps(selector)}).select()")
        self.call("Input.insertText", text=text)
        time.sleep(0.6)  # debounce 150ms + render

    def shot(self, name):
        r = self.call("Page.captureScreenshot", format="png")
        (SHOTS / name).write_bytes(base64.b64decode(r["data"]))
        print("shot", name, flush=True)

def page_info(cdp):
    return cdp.ev("document.querySelector('#ledger-pager-top .ledger-page-info').textContent")

def rows(cdp):
    return cdp.ev("document.querySelectorAll('#ledger-doc table tbody tr').length")

def main():
    SHOTS.mkdir(exist_ok=True)
    if DATA.exists():
        shutil.rmtree(DATA)
    server = subprocess.Popen(
        [sys.executable, "-m", "gharbase", "serve", "--data", str(DATA),
         "--port", str(PORT)], cwd=REPO,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    chrome = None
    try:
        up = False
        for _ in range(100):
            try:
                urllib.request.urlopen(BASE + "/api/v1/health", timeout=2)
                up = True; break
            except Exception:
                time.sleep(0.2)
        check(f"[{PHASE}] server up", up)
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

        # ---- Board + ever-counts (both phases) ----
        cdp.call("Page.navigate", url=BASE + "/")
        check(f"[{PHASE}] board loads logged out", cdp.wait(
            "!document.getElementById('view-board').hidden && "
            "document.getElementById('tasks-passed').textContent !== '–'"))
        passed = str(cdp.ev("document.getElementById('tasks-passed').textContent")).strip()
        check(f"[{PHASE}] board passed = v25 188", passed == "188", passed)
        ever_r = str(cdp.ev("document.getElementById('tasks-ever-rejected').textContent")).strip()
        ever_b = str(cdp.ev("document.getElementById('tasks-ever-blocked').textContent")).strip()
        cur_r = str(cdp.ev("document.getElementById('tasks-rejected').textContent")).strip()
        cur_b = str(cdp.ev("document.getElementById('tasks-blocked').textContent")).strip()
        check(f"[{PHASE}] ever-rejected card = 9 (5+4 de-counts)", ever_r == "9", ever_r)
        check(f"[{PHASE}] ever-blocked card = 1 (Task 100)", ever_b == "1", ever_b)
        check(f"[{PHASE}] current rejected/blocked beside ever = 9/1",
              cur_r == "9" and cur_b == "1", f"{cur_r}/{cur_b}")
        check(f"[{PHASE}] ever labels Hindi-first visible", cdp.ev(
            "document.body.textContent.includes('कभी नामंज़ूर हुए') && "
            "document.body.textContent.includes('कभी रुके हुए')"))
        check(f"[{PHASE}] ever honest note visible", cdp.ev(
            "[...document.querySelectorAll('.note')].some(n=>"
            "n.textContent.includes('पूरे इतिहास'))"))
        zeros = cdp.ev("[document.getElementById('users').textContent,"
                       "document.getElementById('revenue').textContent,"
                       "document.getElementById('cost').textContent].join('|')")
        check(f"[{PHASE}] zeros visible", str(zeros).count("0") >= 3, zeros)
        cdp.shot(f"{PHASE}1-board-ever.png")

        # ---- Ledger + pagination (both phases) ----
        cdp.click('a[href="#/ledger"]')
        check(f"[{PHASE}] ledger view opens", cdp.wait(
            "!document.getElementById('view-ledger').hidden && "
            "document.querySelectorAll('#ledger-doc table tbody tr').length > 0",
            timeout=20))
        if PHASE == "a":
            check("[a] search input ABSENT in pristine v25 (Task 232 not merged yet)",
                  cdp.ev("!document.getElementById('ledger-search')"))
        info1 = page_info(cdp)
        m = re.search(r"(\d+)\s*/\s*(\d+)", info1 or "")
        pages = int(m.group(2)) if m else 0
        check(f"[{PHASE}] pager visible top+bottom, page 1 of N>1",
              bool(m) and m.group(1) == "1" and pages > 1 and cdp.ev(
                  "!document.getElementById('ledger-pager-top').hidden && "
                  "!document.getElementById('ledger-pager-bottom').hidden"),
              info1)
        r1 = rows(cdp)
        check(f"[{PHASE}] page 1 rows within 50-unit cap", 0 < r1 <= 50, r1)
        check(f"[{PHASE}] first/prev disabled, next/last enabled on page 1", cdp.ev(
            "document.querySelector('#ledger-pager-top [data-ledger-page=first]').disabled && "
            "document.querySelector('#ledger-pager-top [data-ledger-page=prev]').disabled && "
            "!document.querySelector('#ledger-pager-top [data-ledger-page=next]').disabled && "
            "!document.querySelector('#ledger-pager-top [data-ledger-page=last]').disabled"))
        first_row_p1 = cdp.ev("document.querySelector('#ledger-doc table tbody tr').textContent")
        cdp.shot(f"{PHASE}2-ledger-page1.png")

        cdp.click('#ledger-pager-top [data-ledger-page="next"]')
        check(f"[{PHASE}] next click -> page 2 + hash route", cdp.wait(
            "document.querySelector('#ledger-pager-top .ledger-page-info')"
            ".textContent.includes('2 /') && location.hash === '#/ledger/ledger/2'",
            timeout=20), page_info(cdp))
        first_row_p2 = cdp.ev("document.querySelector('#ledger-doc table tbody tr').textContent")
        check(f"[{PHASE}] page 2 content differs from page 1",
              first_row_p1 != first_row_p2)
        check(f"[{PHASE}] header repeated on page 2", cdp.ev(
            "document.querySelectorAll('#ledger-doc table thead th').length >= 6"))

        cdp.click('#ledger-pager-bottom [data-ledger-page="last"]')
        check(f"[{PHASE}] last click -> final page, next/last disabled", cdp.wait(
            f"document.querySelector('#ledger-pager-top .ledger-page-info')"
            f".textContent.includes('{pages} / {pages}') && "
            "document.querySelector('#ledger-pager-top [data-ledger-page=next]').disabled",
            timeout=20), page_info(cdp))
        cdp.shot(f"{PHASE}3-ledger-last.png")

        cdp.ev("location.hash = '#/ledger/ledger/999'")
        check(f"[{PHASE}] page 999 clamps to last page", cdp.wait(
            f"document.querySelector('#ledger-pager-top .ledger-page-info')"
            f".textContent.includes('{pages} / {pages}')", timeout=20),
            page_info(cdp))

        cdp.click('#ledger-pager-top [data-ledger-page="first"]')
        check(f"[{PHASE}] first click -> page 1", cdp.wait(
            "document.querySelector('#ledger-pager-top .ledger-page-info')"
            ".textContent.includes('1 /')", timeout=20), page_info(cdp))

        # ---- Search (phase B only: merge preview) ----
        if PHASE == "b":
            check("[b] search input + Hindi label present", cdp.ev(
                "!!document.getElementById('ledger-search') && "
                "document.body.textContent.includes('इस काग़ज़ में खोजो')"))
            check("[b] search aria-live results region present", cdp.ev(
                "document.getElementById('ledger-search-results')"
                ".getAttribute('aria-live') === 'polite'"))

            cdp.type_into("#ledger-search", "BLOCKED")
            check("[b] search BLOCKED filters + count announced", cdp.wait(
                "!document.getElementById('ledger-search-results').hidden && "
                "document.getElementById('ledger-search-results')"
                ".textContent.includes('मिले')", timeout=20),
                cdp.ev("document.getElementById('ledger-search-results').textContent"))
            rb = rows(cdp)
            check("[b] BLOCKED rows fewer than full page, >=1",
                  1 <= rb < r1, f"rows={rb} page1={r1}")
            check("[b] every visible row mentions BLOCKED", cdp.ev(
                "[...document.querySelectorAll('#ledger-doc table tbody tr')]"
                ".every(tr=>tr.textContent.toUpperCase().includes('BLOCKED'))"))
            check("[b] clear button appears while searching", cdp.ev(
                "!document.getElementById('ledger-search-clear').hidden"))
            cdp.shot("b4-search-blocked.png")

            cdp.type_into("#ledger-search", "100 blocked")
            check("[b] AND search '100 blocked' narrows further", cdp.wait(
                "document.querySelectorAll('#ledger-doc table tbody tr').length >= 1 && "
                "[...document.querySelectorAll('#ledger-doc table tbody tr')]"
                ".every(tr=>tr.textContent.includes('100'))", timeout=20),
                f"rows={rows(cdp)}")

            cdp.type_into("#ledger-search", "१८८")
            time.sleep(0.4)
            check("[b] Devanagari digits १८८ search runs, honest result state",
                  cdp.ev("!document.getElementById('ledger-search-results').hidden"),
                  cdp.ev("document.getElementById('ledger-search-results').textContent"))

            cdp.type_into("#ledger-search", "zzzqqq-no-such-word")
            check("[b] no-match search: honest none message, 0 rows", cdp.wait(
                "document.getElementById('ledger-search-results')"
                ".textContent.includes('कुछ नहीं मिला') && "
                "document.querySelectorAll('#ledger-doc table tbody tr').length === 0",
                timeout=20),
                cdp.ev("document.getElementById('ledger-search-results').textContent"))
            cdp.shot("b5-search-none.png")

            cdp.type_into("#ledger-search", "<script>window.__qa4_xss=1</script>")
            time.sleep(0.4)
            check("[b] XSS query inert: no script ran, no script node", cdp.ev(
                "(window.__qa4_xss || 0) === 0 && "
                "!document.querySelector('#ledger-doc script')"))

            # search persists across doc switch, then clear restores
            cdp.type_into("#ledger-search", "audit")
            cdp.wait("document.querySelectorAll('#ledger-doc table tbody tr').length >= 1",
                     timeout=20)
            audit_rows = rows(cdp)
            check("[b] search 'audit' finds rows", audit_rows >= 1, audit_rows)
            cdp.click("#ledger-doc-board")
            check("[b] query survives doc switch to board doc", cdp.wait(
                "document.getElementById('ledger-search').value === 'audit' && "
                "document.getElementById('ledger-raw-link')"
                ".getAttribute('href') === '/public/BOARD.md'", timeout=20))
            cdp.click("#ledger-doc-ledger")
            cdp.wait("document.querySelectorAll('#ledger-doc table tbody tr').length >= 1",
                     timeout=20)
            cdp.click("#ledger-search-clear")
            check("[b] clear restores full pagination page 1", cdp.wait(
                "document.getElementById('ledger-search').value === '' && "
                "document.getElementById('ledger-search-results').hidden && "
                "document.querySelector('#ledger-pager-top .ledger-page-info')"
                ".textContent.includes('1 /')", timeout=20), page_info(cdp))
            check("[b] rows back to full page after clear", rows(cdp) == r1,
                  f"{rows(cdp)} vs {r1}")
            cdp.shot("b6-search-cleared.png")

        # ---- Mobile overflow ----
        cdp.call("Emulation.setDeviceMetricsOverride", width=390, height=844,
                 deviceScaleFactor=2, mobile=True)
        cdp.ev("location.hash = '#/board'")
        cdp.wait("!document.getElementById('view-board').hidden")
        time.sleep(0.4)
        check(f"[{PHASE}] mobile board no h-overflow", cdp.ev(
            "document.documentElement.scrollWidth <= 391"))
        cdp.ev("location.hash = '#/ledger'")
        cdp.wait("!document.getElementById('view-ledger').hidden && "
                 "document.querySelectorAll('#ledger-doc table tbody tr').length > 0",
                 timeout=20)
        time.sleep(0.4)
        check(f"[{PHASE}] mobile ledger/search no h-overflow", cdp.ev(
            "document.documentElement.scrollWidth <= 391"))
        cdp.shot(f"{PHASE}7-mobile.png")
        cdp.call("Emulation.setDeviceMetricsOverride", width=1280, height=900,
                 deviceScaleFactor=1, mobile=False)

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

if __name__ == "__main__":
    main()
