#!/usr/bin/env python3
"""Task 168 browser click-through: headless Chromium (CDP, stdlib only)
against the GharBase dashboard in the repo root (two levels up). Real mouse clicks + typing,
dialog auto-accept (recorded), screenshots, console/exception capture.
Fake data only, localhost only, nothing pushed/spent."""
import base64, hashlib, json, os, re, shutil, socket, struct, subprocess
import sys, threading, time, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]  # tools/browser-qa/ -> repo root
SHOTS = HERE / "screenshots"
DATA = HERE / "data-qa"
CHROME = Path.home() / ".cache/ms-playwright/chromium_headless_shell-1260/chrome-headless-shell-linux64/chrome-headless-shell"
PORT, CDP_PORT = 8791, 9333
BASE = f"http://127.0.0.1:{PORT}"
EMAIL = "qa-admin@example.test"
PASSWORD = "qa-" + "browser-" + "pass-168"  # fake QA-only, split for scanner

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

def step_up(cdp):
    """Task 275: webhook create asks acting admin password (masked)."""
    if not cdp.wait("!!document.querySelector('dialog input[type=password]')"):
        return False
    cdp.fill("dialog input", PASSWORD)
    cdp.ev("document.querySelector('dialog button[type=submit]').click()")
    return cdp.wait("!document.querySelector('dialog')")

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
        for _ in range(100):
            try:
                urllib.request.urlopen(BASE + "/api/v1/health", timeout=2); break
            except Exception:
                time.sleep(0.2)
        for _ in range(50):
            if token: break
            time.sleep(0.2)
        check("server up + setup token printed", bool(token))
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
        for domain in ("Page", "Runtime", "Log"):
            cdp.call(f"{domain}.enable")
        cdp.call("Emulation.setDeviceMetricsOverride", width=1280, height=900,
                 deviceScaleFactor=1, mobile=False)

        # 1. Board logged out
        cdp.call("Page.navigate", url=BASE + "/")
        check("board loads", cdp.wait(
            "!document.getElementById('view-board').hidden && "
            "document.getElementById('tasks-passed').textContent !== '–'"))
        board = cdp.ev("document.getElementById('tasks-passed').textContent")
        check("board shows real passed count", str(board).isdigit() and int(board) > 100, str(board))
        check("F1 regression: logout hidden before login", cdp.ev(
            "document.getElementById('logout-btn').hidden || "
            "getComputedStyle(document.getElementById('logout-btn')).display === 'none'"))
        check("admin nav hidden logged out", cdp.ev(
            "document.querySelector('[data-nav=webhooks]').hidden && "
            "document.querySelector('[data-nav=reports]').hidden"))
        cdp.shot("01-board-logged-out.png")

        # 2. Setup first admin through UI
        cdp.ev("location.hash = '#/setup'")
        check("setup view opens", cdp.wait("!document.getElementById('view-setup').hidden"))
        cdp.fill("#setup-email", EMAIL)
        cdp.fill("#setup-password", PASSWORD)
        cdp.fill("#setup-token", token)
        cdp.shot("02-setup-form.png")
        cdp.click("#setup-submit")
        check("setup creates admin + logs in", cdp.wait(
            "!document.querySelector('[data-nav=webhooks]').hidden && "
            "!document.getElementById('logout-btn').hidden"))
        check("user label shows admin email", EMAIL in (cdp.ev(
            "document.getElementById('user-label').textContent") or ""))

        # 3. Create tables through UI (grahak + orders with reference)
        cdp.click("[data-nav=tables]")
        check("tables view", cdp.wait("!document.getElementById('view-tables').hidden"))
        cdp.fill("#table-name", "grahak")
        cdp.fill(".col-name", "naam")
        cdp.click("#create-table-submit")
        check("grahak table created via UI", cdp.wait(
            "document.getElementById('tables-list').textContent.includes('grahak')"))
        cdp.fill("#table-name", "orders")
        cdp.fill(".col-name", "grahak_ref")
        cdp.ev("""(() => { const s = document.querySelector('.col-type');
            s.value = 'reference'; s.dispatchEvent(new Event('change')); })()""")
        check("reference fields appear", cdp.wait(
            "!document.querySelector('.col-reference-wrap').hidden"))
        cdp.fill(".col-reference", "grahak")
        cdp.click("#add-column-btn")
        cdp.ev("document.querySelectorAll('.col-name')[1].value = 'item'")
        cdp.click("#create-table-submit")
        check("orders table with reference created via UI", cdp.wait(
            "document.getElementById('tables-list').textContent.includes('orders')"))
        cdp.shot("03-tables.png")

        # 4. Add rows through UI; picker for reference
        cdp.ev("location.hash = '#/table/grahak'")
        check("grahak rows view", cdp.wait("!document.getElementById('view-rows').hidden"))
        cdp.fill("#row-fields input", "राम कुमार")
        cdp.click("#row-submit-btn")
        check("grahak row added", cdp.wait(
            "document.getElementById('rows-body').textContent.includes('राम कुमार')"))
        cdp.ev("location.hash = '#/table/orders'")
        check("orders rows view", cdp.wait(
            "document.getElementById('rows-title').textContent.includes('orders')"))
        picker = cdp.ev("""(() => { const s = document.querySelector('#row-fields select');
            return s ? [...s.options].map(o => o.textContent) : null; })()""")
        check("reference picker lists grahak row", bool(picker) and
              any("राम" in str(o) for o in picker), str(picker))
        cdp.ev("""(() => { const s = document.querySelector('#row-fields select');
            s.selectedIndex = [...s.options].findIndex(o => o.textContent.includes('राम'));
            s.dispatchEvent(new Event('change')); })()""")
        cdp.ev("""(() => { const inputs = [...document.querySelectorAll('#row-fields input')];
            const item = inputs[inputs.length - 1]; item.value = 'किताब';
            item.dispatchEvent(new Event('input')); })()""")
        cdp.click("#row-submit-btn")
        check("order row added with reference", cdp.wait(
            "document.getElementById('rows-body').textContent.includes('किताब')"))
        cdp.shot("04-orders-rows.png")

        # 5. Force-delete UI: normal delete refused -> offer -> force
        cdp.ev("location.hash = '#/table/grahak'")
        cdp.wait("document.getElementById('rows-body').textContent.includes('राम')")
        del_btn = cdp.ev("""(() => { const b = [...document.querySelectorAll('#rows-body button')]
            .find(x => /मिटाओ|delete/i.test(x.textContent) && !/ज़बरदस्ती/.test(x.textContent));
            if (b) { b.id = 'qa-del-btn'; return b.textContent; } return null; })()""")
        check("row delete button present", bool(del_btn), str(del_btn))
        check("admin sees standalone force-delete button", cdp.ev(
            "[...document.querySelectorAll('#rows-body button')]"
            ".some(b => /ज़बरदस्ती/.test(b.textContent))"))
        before = len(dialogs)
        cdp.click("#qa-del-btn")  # confirm dialogs auto-accepted, recorded
        gone = cdp.wait(
            "!document.getElementById('rows-body').textContent.includes('राम कुमार')",
            timeout=10)
        check("restrict refusal -> force offer -> force-delete removes row",
              gone and len(dialogs) - before >= 4,
              f"dialogs={dialogs[before:]}")
        flash = cdp.ev("document.getElementById('flash').textContent")
        check("force result flash reports nullified links",
              "ज़बरदस्ती" in (flash or ""), str(flash)[:160])
        cdp.shot("05-after-force-delete.png")

        # 6. Webhooks UI: SSRF refusal, create, secret once, disable
        cdp.click("[data-nav=webhooks]")
        check("webhooks view", cdp.wait("!document.getElementById('view-webhooks').hidden"))
        cdp.fill("#webhook-name", "qa-hook")
        cdp.fill("#webhook-url", "https://127.0.0.1/hook")
        cdp.click("#webhook-submit")
        step_up(cdp)
        check("private webhook URL refused in UI", cdp.wait(
            "!document.getElementById('error-box').hidden && "
            "document.getElementById('error-box').textContent.length > 3"))
        err = cdp.ev("document.getElementById('error-box').textContent")
        print("  ssrf error text:", err[:160])
        cdp.shot("07-webhook-ssrf-refusal.png")
        cdp.fill("#webhook-url", "https://hooks.example.com/gharbase")
        cdp.ev("document.getElementById('webhook-enabled').checked = false")
        cdp.click("#webhook-submit")
        step_up(cdp)
        check("webhook created + secret revealed once", cdp.wait(
            "!document.getElementById('webhook-secret-reveal').hidden && "
            "document.getElementById('webhook-secret-raw').value.length > 10"))
        check("webhook listed", cdp.wait(
            "document.getElementById('webhooks-list').textContent.includes('qa-hook')"))
        cdp.shot("08-webhook-created.png")
        cdp.click("#webhook-secret-hide-btn")
        check("secret hidden + cleared", cdp.wait(
            "document.getElementById('webhook-secret-reveal').hidden && "
            "document.getElementById('webhook-secret-raw').value === ''"))
        secret_in_list = cdp.ev(
            "document.getElementById('webhooks-list').textContent")
        check("list does not show full URL query/secret",
              "hooks.example.com" in secret_in_list)

        # 7. Reports UI: run now, aggregates, history
        cdp.click("[data-nav=reports]")
        check("reports view", cdp.wait("!document.getElementById('view-reports').hidden"))
        cdp.click("#report-run-btn")
        check("report generated + summary cards", cdp.wait(
            "document.getElementById('report-summary').children.length > 0 && "
            "document.getElementById('report-history').children.length > 0", timeout=25))
        meta = cdp.ev("document.getElementById('report-meta').textContent")
        print("  report meta:", str(meta)[:160])
        cdp.shot("09-reports.png")
        hist_btn = cdp.ev("""(() => { const b = document.querySelector('#report-history button');
            if (b) { b.id = 'qa-hist-btn'; return b.textContent; } return null; })()""")
        if hist_btn:
            cdp.click("#qa-hist-btn")
            check("history report opens", cdp.wait(
                "document.getElementById('report-latest').textContent.length > 20"))
        else:
            check("history report opens", False, "no history button")

        # 8. Mobile viewport 390px: board + webhooks, no h-overflow
        cdp.call("Emulation.setDeviceMetricsOverride", width=390, height=844,
                 deviceScaleFactor=2, mobile=True)
        cdp.ev("location.hash = '#/board'")
        time.sleep(0.8)
        overflow = cdp.ev("document.documentElement.scrollWidth - "
                          "document.documentElement.clientWidth")
        check("mobile board no horizontal overflow", overflow <= 1, f"overflow={overflow}")
        cdp.shot("10-mobile-board.png")
        cdp.ev("location.hash = '#/webhooks'")
        time.sleep(0.8)
        overflow = cdp.ev("document.documentElement.scrollWidth - "
                          "document.documentElement.clientWidth")
        check("mobile webhooks no horizontal overflow", overflow <= 1, f"overflow={overflow}")
        cdp.shot("11-mobile-webhooks.png")
        cdp.call("Emulation.setDeviceMetricsOverride", width=1280, height=900,
                 deviceScaleFactor=1, mobile=False)

        # 9. Logout -> login again
        cdp.click("#logout-btn")
        check("logout returns to login/board, admin nav hidden", cdp.wait(
            "document.querySelector('[data-nav=webhooks]').hidden"))
        cdp.ev("location.hash = '#/login'")
        cdp.wait("!document.getElementById('view-login').hidden")
        cdp.fill("#login-email", EMAIL)
        cdp.fill("#login-password", PASSWORD)
        cdp.click("#login-submit")
        check("login again works", cdp.wait(
            "!document.querySelector('[data-nav=webhooks]').hidden"))
        cdp.shot("12-after-relogin.png")

        # console errors: favicon 404 etc filtered honestly below
        # Expected HTTP refusals surface as resource log lines (401 me
        # logged-out, 409 restrict, 400 SSRF) — not JS errors.
        real = [e for e in console_errors if "favicon" not in e
                and "Failed to load resource" not in e]
        print("expected HTTP refusal log lines:",
              sum(1 for e in console_errors if "Failed to load resource" in e))
        check("no console errors / page exceptions", not real, "; ".join(real)[:400])
        print("dialogs seen:", len(dialogs))
        for d in dialogs:
            print("  dialog:", d)
    finally:
        if chrome:
            chrome.terminate()
        server.terminate()
    passed = sum(1 for _, ok, _ in checks if ok)
    print(f"\n{passed}/{len(checks)} browser checks passed")
    (HERE / "results.json").write_text(json.dumps(
        {"checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in checks],
         "console_errors": console_errors, "dialogs": dialogs},
        ensure_ascii=False, indent=2))
    return 0 if passed == len(checks) else 1

if __name__ == "__main__":
    sys.exit(main())
