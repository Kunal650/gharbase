#!/usr/bin/env python3
"""Task 256 browser QA5: quota UI (Task 248) + board, headless Chromium.

CDP, stdlib only, against ./repo. Phase A = pristine canonical v27
(board 200; quota card ABSENT -- Task 248 not merged yet, recorded).
Phase B = v27 + Task 248 quota UI 3-way-merged in (merge preview for
v28): quota card end-to-end (setup admin -> table -> rows -> counts
rise -> delete -> counts fall -> refresh -> language switch) plus
board/ledger-search regression. Real mouse clicks + typing,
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
PORT, CDP_PORT = 8795, 9337
BASE = f"http://127.0.0.1:{PORT}"
EMAIL = "qa5-admin@example.test"
PASSWORD = "-".join(['Qa5!Fake', 'Str0ng', '987'])  # fake QA-only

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

    def fill(self, selector, text):
        self.click(selector)
        self.ev(f"document.querySelector({json.dumps(selector)}).select()")
        self.call("Input.insertText", text=text)
        time.sleep(0.15)

    def shot(self, name):
        r = self.call("Page.captureScreenshot", format="png")
        (SHOTS / name).write_bytes(base64.b64decode(r["data"]))
        print("shot", name, flush=True)

def quota_text(cdp):
    return cdp.ev("document.getElementById('quota-body') ? "
                  "document.getElementById('quota-body').textContent : ''") or ""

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

        # ---- Board logged out (both phases) ----
        cdp.call("Page.navigate", url=BASE + "/")
        check(f"[{PHASE}] board loads logged out", cdp.wait(
            "!document.getElementById('view-board').hidden && "
            "document.getElementById('tasks-passed').textContent !== '–'"))
        passed = str(cdp.ev("document.getElementById('tasks-passed').textContent")).strip()
        check(f"[{PHASE}] board passed = v27 200", passed == "200", passed)
        ever = cdp.ev("[document.getElementById('tasks-ever-rejected').textContent,"
                      "document.getElementById('tasks-ever-blocked').textContent,"
                      "document.getElementById('tasks-rejected').textContent,"
                      "document.getElementById('tasks-blocked').textContent].join('|')")
        check(f"[{PHASE}] ever/current rejected-blocked = 9|1|9|1",
              str(ever).strip() == "9|1|9|1", ever)
        zeros = cdp.ev("[document.getElementById('users').textContent,"
                       "document.getElementById('revenue').textContent,"
                       "document.getElementById('cost').textContent].join('|')")
        check(f"[{PHASE}] zeros visible", str(zeros).count("0") >= 3, zeros)
        if PHASE == "a":
            check("[a] quota card ABSENT in pristine v27 (Task 248 not merged yet)",
                  cdp.ev("!document.getElementById('quota-card')"))
        cdp.shot(f"{PHASE}1-board.png")

        # ---- Ledger search + pagination regression (both phases) ----
        cdp.click('a[href="#/ledger"]')
        check(f"[{PHASE}] ledger view + search present (Task 232 merged)", cdp.wait(
            "!document.getElementById('view-ledger').hidden && "
            "!!document.getElementById('ledger-search') && "
            "document.querySelectorAll('#ledger-doc table tbody tr').length > 0",
            timeout=20))
        info = cdp.ev("document.querySelector('#ledger-pager-top .ledger-page-info').textContent")
        m = re.search(r"(\d+)\s*/\s*(\d+)", info or "")
        check(f"[{PHASE}] pager page 1 of N>1", bool(m) and m.group(1) == "1"
              and int(m.group(2)) > 1, info)
        cdp.fill("#ledger-search", "BLOCKED")
        check(f"[{PHASE}] search BLOCKED filters rows", cdp.wait(
            "document.querySelectorAll('#ledger-doc table tbody tr').length >= 1 && "
            "[...document.querySelectorAll('#ledger-doc table tbody tr')]"
            ".every(tr=>tr.textContent.toUpperCase().includes('BLOCKED'))",
            timeout=20))
        cdp.click("#ledger-search-clear")
        check(f"[{PHASE}] clear restores page 1", cdp.wait(
            "document.getElementById('ledger-search').value === '' && "
            "document.querySelector('#ledger-pager-top .ledger-page-info')"
            ".textContent.includes('1 /')", timeout=20))

        # ---- Setup admin through UI (both phases) ----
        cdp.ev("location.hash = '#/setup'")
        check(f"[{PHASE}] setup view opens", cdp.wait(
            "!document.getElementById('view-setup').hidden"))
        cdp.fill("#setup-email", EMAIL)
        cdp.fill("#setup-password", PASSWORD)
        cdp.fill("#setup-token", token)
        cdp.click("#setup-submit")
        ok_setup = cdp.wait(
            "!document.getElementById('logout-btn').hidden && "
            f"document.getElementById('user-label').textContent.includes({json.dumps(EMAIL)})")
        check(f"[{PHASE}] setup creates admin + logs in", ok_setup,
              "" if ok_setup else cdp.ev("document.body.innerText.slice(0,300)"))

        # ---- Tables view / quota card ----
        cdp.click("[data-nav=tables]")
        check(f"[{PHASE}] tables view opens", cdp.wait(
            "!document.getElementById('view-tables').hidden"))
        if PHASE == "a":
            time.sleep(0.6)
            check("[a] quota card still ABSENT after login in pristine v27",
                  cdp.ev("!document.getElementById('quota-card')"))
        else:
            check("[b] quota card Hindi title + honest note visible", cdp.wait(
                "!!document.getElementById('quota-card') && "
                "document.getElementById('quota-card').textContent"
                ".includes('जगह की सीमा (Quota)') && "
                "document.getElementById('quota-card').textContent"
                ".includes('मिटाना हमेशा चलेगा')", timeout=20))
            check("[b] quota own rows starts 0 of 2,00,000 cap", cdp.wait(
                "document.getElementById('quota-body').textContent"
                ".includes('तुम्हारे rows: 0') && "
                "document.getElementById('quota-body').textContent"
                ".includes('2,00,000')", timeout=20), quota_text(cdp)[:160])
            bars = cdp.ev("[...document.querySelectorAll('#quota-body "
                          "[role=progressbar]')].map(b=>b.getAttribute('aria-valuemax')"
                          "+':'+b.getAttribute('aria-valuenow')).join('|')")
            check("[b] 2 progressbars, caps rows 200000 + bytes 268435456, now 0",
                  bars == "200000:0|268435456:0", bars)
            check("[b] quota body aria-live polite + refresh button Hindi", cdp.ev(
                "document.getElementById('quota-body').getAttribute('aria-live')"
                " === 'polite' && document.getElementById('quota-refresh')"
                ".textContent.includes('फिर गिनो')"))
            cdp.shot("b2-quota-empty.png")

        # ---- Create table + rows through UI (both phases) ----
        cdp.fill("#table-name", "grahak")
        cdp.fill(".col-name", "naam")
        cdp.click("#create-table-submit")
        check(f"[{PHASE}] grahak table created via UI", cdp.wait(
            "document.getElementById('tables-list').textContent.includes('grahak')",
            timeout=20))
        cdp.ev("location.hash = '#/table/grahak'")
        check(f"[{PHASE}] grahak rows view", cdp.wait(
            "!document.getElementById('view-rows').hidden"))
        for name in ("राम कुमार", "सीता देवी"):
            cdp.fill("#row-fields input", name)
            cdp.click("#row-submit-btn")
            check(f"[{PHASE}] row added: {name}", cdp.wait(
                f"document.body.textContent.includes({json.dumps(name)})",
                timeout=20))

        if PHASE == "b":
            # ---- Quota counts rise ----
            cdp.click("[data-nav=tables]")
            check("[b] quota own rows = 2 after adding 2 rows", cdp.wait(
                "document.getElementById('quota-body').textContent"
                ".includes('तुम्हारे rows: 2')", timeout=20),
                quota_text(cdp)[:200])
            check("[b] per-table list shows grahak — 2 rows", cdp.ev(
                "document.getElementById('quota-body').textContent"
                ".includes('तालिका के हिसाब से') && "
                "document.getElementById('quota-body').textContent"
                ".includes('grahak — 2 rows')"), quota_text(cdp)[:240])
            check("[b] admin totals + grand total visible (admin)", cdp.ev(
                "document.getElementById('quota-body').textContent"
                ".includes('सभी तालिकाएँ कुल (सिर्फ़ admin)') && "
                "document.getElementById('quota-body').textContent"
                ".includes('सब कुल: 2 rows')"), quota_text(cdp)[:300])
            now = cdp.ev("document.querySelector('#quota-body [role=progressbar]')"
                         ".getAttribute('aria-valuenow')")
            check("[b] rows progressbar aria-valuenow = 2", now == "2", now)
            cdp.shot("b3-quota-2rows.png")

            # refresh recounts, same honest number
            cdp.click("#quota-refresh")
            check("[b] refresh (फिर गिनो) recounts, still 2", cdp.wait(
                "document.getElementById('quota-body').textContent"
                ".includes('तुम्हारे rows: 2')", timeout=20))

            # language switch re-renders quota card
            cdp.click('[data-lang="en"]')
            check("[b] English switch: Space limit (Quota), Your rows: 2", cdp.wait(
                "document.getElementById('quota-card').textContent"
                ".includes('Space limit (Quota)') && "
                "document.getElementById('quota-body').textContent"
                ".includes('Your rows: 2')", timeout=20))
            cdp.click('[data-lang="hinglish"]')
            check("[b] Hinglish switch: Jagah ki seema, Tumhare rows: 2", cdp.wait(
                "document.getElementById('quota-card').textContent"
                ".includes('Jagah ki seema (Quota)') && "
                "document.getElementById('quota-body').textContent"
                ".includes('Tumhare rows: 2')", timeout=20))
            cdp.click('[data-lang="hi"]')
            check("[b] Hindi switch back: जगह की सीमा, तुम्हारे rows: 2", cdp.wait(
                "document.getElementById('quota-card').textContent"
                ".includes('जगह की सीमा (Quota)') && "
                "document.getElementById('quota-body').textContent"
                ".includes('तुम्हारे rows: 2')", timeout=20))

            # ---- Delete one row via UI, quota falls ----
            cdp.ev("location.hash = '#/table/grahak'")
            check("[b] back to grahak rows for delete", cdp.wait(
                "!document.getElementById('view-rows').hidden && "
                "document.body.textContent.includes('सीता देवी')", timeout=20))
            clicked = cdp.ev("""(() => { const b = [...document.querySelectorAll('button')]
                .find(x => /मिटाओ/.test(x.textContent) && !/ज़बरदस्ती/.test(x.textContent));
                if (!b) return false; b.scrollIntoView({block:'center'}); b.click();
                return true; })()""")
            check("[b] row delete button clicked (dialog auto-accepted)", clicked)
            check("[b] one row gone after delete", cdp.wait(
                "!document.body.textContent.includes('राम कुमार') || "
                "!document.body.textContent.includes('सीता देवी')", timeout=20))
            cdp.click("[data-nav=tables]")
            check("[b] quota own rows = 1 after delete (mitana chala)", cdp.wait(
                "document.getElementById('quota-body').textContent"
                ".includes('तुम्हारे rows: 1') && "
                "document.getElementById('quota-body').textContent"
                ".includes('grahak — 1 rows')", timeout=20),
                quota_text(cdp)[:200])
            cdp.shot("b4-quota-1row.png")

        # ---- Mobile overflow ----
        cdp.call("Emulation.setDeviceMetricsOverride", width=390, height=844,
                 deviceScaleFactor=2, mobile=True)
        cdp.ev("location.hash = '#/board'")
        cdp.wait("!document.getElementById('view-board').hidden")
        time.sleep(0.4)
        check(f"[{PHASE}] mobile board no h-overflow", cdp.ev(
            "document.documentElement.scrollWidth <= 391"))
        cdp.ev("location.hash = '#/tables'")
        cdp.wait("!document.getElementById('view-tables').hidden", timeout=20)
        time.sleep(0.6)
        check(f"[{PHASE}] mobile tables/quota no h-overflow", cdp.ev(
            "document.documentElement.scrollWidth <= 391"))
        cdp.shot(f"{PHASE}5-mobile.png")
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
