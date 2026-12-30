#!/usr/bin/env python3
"""Task 375 Browser QA13: canonical v42 (board 281) new surface:
Audit11 Mediums canonical - JSON depth cap row UI, permission
widening step-up, prefixed-rels DOCX upload refusal in Chromium. Headless via CDP,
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
PORT, CDP_PORT = 8813, 9355
BASE = f"http://127.0.0.1:{PORT}"
EMAIL = "qa375-admin@example.test"
PASSWORD = "-".join(["Qa375", "Mausam", "Kitab", "Chai", "9!x"])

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

WRONG = "-".join(["galat", "password", "375"])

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

        cdp.call("Page.navigate", url=BASE + "/")
        check("board loads logged out, passed=281 (v42 canonical)", cdp.wait(
            "!document.getElementById('view-board').hidden && "
            "document.getElementById('tasks-passed').textContent.trim()==='281'",
            timeout=20))
        vt = cdp.ev("document.getElementById('board-progressbar')"
                    ".getAttribute('aria-valuetext')")
        check("board progressbar aria-valuetext 2.81% (281 / 10000)",
              vt == "2.81% (281 / 10000)", vt)
        cards = cdp.ev("""({users:document.getElementById('users').textContent.trim(),
          rejected:document.getElementById('tasks-rejected').textContent.trim(),
          blocked:document.getElementById('tasks-blocked').textContent.trim()})""")
        check("board zeros/failures visible (0 users, rejected 17, blocked 1)",
              cards["users"]=="0" and cards["rejected"]=="17"
              and cards["blocked"]=="1", cards)
        cdp.shot("1-board.png")

        # Setup admin via UI.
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

        # Create table via UI: title text + payload json.
        cdp.ev("location.hash = '#/tables'")
        check("tables view loads", cdp.wait(
            "!document.getElementById('view-tables').hidden && "
            "document.querySelectorAll('#column-rows .col-name').length>=1",
            timeout=15))
        cdp.fill("#table-name", "qa375_items")
        cdp.fill("#column-rows .col-name", "title")
        cdp.click("#add-column-btn")
        cdp.ev("""(() => { const rows=document.querySelectorAll('#column-rows .column-row');
          const r=rows[rows.length-1];
          r.querySelector('.col-name').value='payload';
          r.querySelector('.col-type').value='json';
          r.querySelector('.col-type').dispatchEvent(new Event('change',{bubbles:true}));
          return rows.length; })()""")
        cdp.click("#create-table-submit")
        check("table qa375_items created via UI", cdp.wait(
            "document.getElementById('tables-list').textContent.includes('qa375_items')",
            timeout=15), err_text(cdp))
        cdp.shot("2-tables.png")

        # Open table, shallow JSON row succeeds.
        cdp.ev("document.querySelector('a[href=\"#/table/qa375_items\"]').click()")
        check("rows view with json textarea", cdp.wait(
            "!document.getElementById('view-rows').hidden && "
            "!!document.querySelector('#row-field-payload') && "
            "document.querySelector('#row-field-payload').tagName==='TEXTAREA'",
            timeout=15))
        cdp.fill("#row-field-title", "pehli kitab")
        cdp.fill("#row-field-payload", '{"a":{"b":1}}')
        cdp.click("#row-submit-btn")
        check("shallow JSON row saved + listed", cdp.wait(
            "document.getElementById('rows-body').textContent.includes('pehli kitab')",
            timeout=15), err_text(cdp))

        # Audit11 data M4: depth-150 JSON refused at write via UI.
        deep = "[" * 150 + '"leaf"' + "]" * 150
        cdp.fill("#row-field-title", "gehri kitab")
        cdp.fill("#row-field-payload", deep)
        cdp.click("#row-submit-btn")
        check("depth-150 JSON row refused, error shown in place", cdp.wait(
            "!document.getElementById('error-box').hidden && "
            "document.getElementById('error-box').textContent.length>0",
            timeout=15), err_text(cdp))
        time.sleep(0.5)
        rows_now = cdp.ev("""({n:document.querySelectorAll('#rows-body tr').length,
          hasDeep:document.getElementById('rows-body').textContent.includes('gehri'),
          hash:location.hash})""")
        check("deep row not landed, no login bounce",
              rows_now["n"]==1 and not rows_now["hasDeep"]
              and "login" not in rows_now["hash"], rows_now)
        cdp.shot("3-deep-refused.png")

        # Audit11 auth M1 surface (no permission UI exists; page-context
        # fetch with the real session+CSRF): widening needs step-up,
        # narrowing is session-only, re-widen without password refused.
        perm = cdp.ev("""(async () => {
          const H = {'Content-Type':'application/json','X-CSRF-Token':state.csrf};
          const patch = async (body) => {
            const r = await fetch('/api/v1/tables/qa375_items/permissions',
              {method:'PATCH', headers:H, body:JSON.stringify(body)});
            return r.status; };
          const out = {};
          out.noPw = await patch({read_rule:'member'});
          out.wrongPw = await patch({read_rule:'member', admin_password:'galat-pas' + 'sword-375'});
          out.correctPw = await patch({read_rule:'member', admin_password:PASSWORD_PLACEHOLDER});
          out.narrow = await patch({read_rule:'admin'});
          out.rewidenNoPw = await patch({read_rule:'member'});
          const g = await fetch('/api/v1/tables/qa375_items');
          const j = await g.json();
          out.finalRule = ((j.data||{}).table||j.data||{}).read_rule;
          return out; })()""".replace("PASSWORD_PLACEHOLDER", json.dumps(PASSWORD)))
        check("widen without password refused", perm["noPw"] in (400,401,403,429), perm)
        check("widen with wrong password refused", perm["wrongPw"] in (400,401,403,429), perm)
        check("widen with correct password succeeds", perm["correctPw"]==200, perm)
        check("narrow session-only succeeds", perm["narrow"]==200, perm)
        check("re-widen without password refused, final rule admin",
              perm["rewidenNoPw"] in (400,401,403,429)
              and perm["finalRule"]=="admin", perm)

        # Audit11 data M1: prefixed-rels external template DOCX refused
        # via real file-upload UI; prefixed hyperlink DOCX allowed.
        import io as _io, zipfile as _zf
        def make_docx(rel_type):
            rels = ('<?xml version="1.0" encoding="UTF-8"?>'
              '<r:Relationships xmlns:r="http://schemas.openxmlformats.org/package/2006/relationships">'
              f'<r:Relationship Id="r1" Type="{rel_type}" '
              'Target="https://example.invalid/x" TargetMode="External"/>'
              '</r:Relationships>').encode()
            buf = _io.BytesIO()
            with _zf.ZipFile(buf, "w", _zf.ZIP_DEFLATED) as z:
                z.writestr("[Content_Types].xml", b"<Types/>")
                z.writestr("word/document.xml", b"<w:document/>")
                z.writestr("word/_rels/document.xml.rels", rels)
            return buf.getvalue()
        bad = HERE / "qa375-bad.docx"; okf = HERE / "qa375-ok.docx"
        bad.write_bytes(make_docx(
            "http://schemas.microsoft.com/office/2006/relationships/attachedTemplate"))
        okf.write_bytes(make_docx(
            "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink"))
        cdp.ev("location.hash = '#/files'")
        check("files view loads", cdp.wait(
            "!document.getElementById('view-files').hidden", timeout=15))
        def set_file(path):
            doc = cdp.call("DOM.getDocument")["root"]["nodeId"]
            node = cdp.call("DOM.querySelector", nodeId=doc,
                            selector="#upload-file")["nodeId"]
            cdp.call("DOM.setFileInputFiles", nodeId=node, files=[str(path)])
        set_file(bad)
        cdp.click("#upload-submit")
        check("prefixed external-template DOCX refused, error shown",
              cdp.wait("!document.getElementById('error-box').hidden && "
                       "document.getElementById('error-box').textContent.length>0",
                       timeout=15), err_text(cdp))
        time.sleep(0.5)
        check("bad.docx not in files list",
              not cdp.ev("document.getElementById('files-list')"
                         ".textContent.includes('qa375-bad')"))
        cdp.shot("4-upload-refused.png")
        set_file(okf)
        cdp.click("#upload-submit")
        check("prefixed hyperlink DOCX uploaded + listed", cdp.wait(
            "document.getElementById('files-list').textContent.includes('qa375-ok')",
            timeout=15), err_text(cdp))
        bad.unlink(missing_ok=True); okf.unlink(missing_ok=True)

        # Mobile rows layout.
        cdp.call("Emulation.setDeviceMetricsOverride", width=390,
                 height=844, deviceScaleFactor=2, mobile=True)
        cdp.ev("location.hash = '#/table/qa375_items'")
        cdp.wait("!document.getElementById('view-rows').hidden", timeout=15)
        check("mobile 390px rows: no h-overflow",
              cdp.ev("document.documentElement.scrollWidth <= 391"))
        cdp.shot("5-mobile-rows.png")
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
    print(f"\nQA13: {passed}/{len(checks)} checks passed")
    (HERE / "results.json").write_text(json.dumps(
        {"passed": passed, "total": len(checks),
         "checks": [{"name": n, "ok": ok, "detail": d}
                    for n, ok, d in checks],
         "console_errors": console_errors, "native_dialogs": dialogs},
        ensure_ascii=False, indent=1), encoding="utf-8")
    sys.exit(0 if passed == len(checks) else 1)

if __name__ == "__main__":
    main()
