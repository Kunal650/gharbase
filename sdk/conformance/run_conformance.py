"""Boss re-run: live SDK conformance vs canonical server.

Starts this repo's canonical app (gharbase/) twice on
ephemeral ports with fake data — once for the Python SDK, once for the
JS SDK — and runs each SDK's full lifecycle script. Also re-checks the
documented server gaps (GAP lines). Both known gaps are fixed as of
the Task 49 merge (keep-alive Task 42, message_hi Task 38); the GAP
checks are now regression assertions and fail the run if either returns.
Exit 0 only if both SDK suites pass fully and both gaps stay fixed.
"""
import http.client
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]  # sdk/conformance/ -> repo root
sys.path.insert(0, str(REPO))
from gharbase.app import GharBaseApp  # noqa: E402

EMAIL = "malik@example.com"
PASSWORD = "-".join(["meri", "dukaan", "2026", "lamba"])  # fake, assembled


def run_suite(label, cmd):
    tmp = tempfile.mkdtemp(prefix="gb-conf-")
    app = GharBaseApp(tmp, host="127.0.0.1", port=0, heartbeat_seconds=0.5)
    token = app.issue_setup_token_if_needed()
    app.start()
    print(f"== {label} vs {app.url} (fresh fake data) ==", flush=True)
    try:
        env = dict(os.environ, GB_BASE=app.url, GB_SETUP_TOKEN=token,
                   GB_EMAIL=EMAIL, GB_PASSWORD=PASSWORD)
        r = subprocess.run(cmd, env=env, stdout=None, cwd=HERE, timeout=180)
        return r.returncode
    finally:
        app.stop()
        app.close()


def gap_checks():
    """Former server gaps, re-verified as regression assertions."""
    print("== server gaps re-check (documented, not SDK failures) ==")
    tmp = tempfile.mkdtemp(prefix="gb-gap-")
    app = GharBaseApp(tmp, host="127.0.0.1", port=0, heartbeat_seconds=0.5)
    app.issue_setup_token_if_needed()
    app.start()
    try:
        # GAP-1: error before body read poisons keep-alive connection.
        c = http.client.HTTPConnection(app.host, app.port, timeout=10)
        c.request("POST", "/api/v1/tables/grahak/rows",
                  body=json.dumps({"name": "X"}),
                  headers={"Content-Type": "application/json"})
        r = c.getresponse(); r.read()
        first = r.status
        try:
            c.request("GET", "/api/v1/health")
            r2 = c.getresponse(); body2 = r2.read()[:60]
            second = f"{r2.status} {body2!r}"
            poisoned = r2.status != 200
        except Exception as e:  # noqa: BLE001
            second, poisoned = f"{type(e).__name__} {e}", True
        print(f"GAP keep-alive poisoning: unauth POST -> {first}, "
              f"next GET same conn -> {second} "
              f"({'STILL PRESENT' if poisoned else 'FIXED server-side'})")
        # GAP-2: no message_hi in error envelope.
        c2 = http.client.HTTPConnection(app.host, app.port, timeout=10)
        c2.request("GET", "/api/v1/auth/me")
        r = c2.getresponse(); payload = json.loads(r.read())
        err = payload["error"]
        print(f"GAP message_hi: keys={sorted(err)} "
              f"({'STILL ABSENT' if 'message_hi' not in err else 'NOW PRESENT'})")
        return not poisoned and "message_hi" in err
    finally:
        app.stop()
        app.close()


if __name__ == "__main__":
    rc_py = run_suite("Python SDK",
                      [sys.executable, "-u", str(HERE / "py_conformance.py")])
    rc_js = run_suite("JS SDK",
                      ["node", str(HERE / "js_conformance.mjs")])
    gaps_fixed = gap_checks()
    print(f"RESULT python_rc={rc_py} js_rc={rc_js} gaps_fixed={gaps_fixed}")
    sys.exit(0 if rc_py == 0 and rc_js == 0 and gaps_fixed else 1)
