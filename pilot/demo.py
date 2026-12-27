#!/usr/bin/env python3
"""One-command GharBase pilot demo (nakli kirana data).

    python3 demo.py              # doctor + demo load + server smoke test
    python3 demo.py --serve      # upar wala sab, phir server chalta rahega
                                 # (browser me http://127.0.0.1:8765 kholo,
                                 #  band karne ke liye Ctrl+C)

Default mode server ko chalu karke /api/v1/health check karta hai aur
band kar deta hai — ye proof hai ki demo sach me chala, sirf daava nahi.
Data 100% nakli hai (Demo naam, 900000000x phone). Asli data is folder
me kabhi mat dalo; pilot ka asli setup alag khaali folder se hoga.
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path

import doctor
import load_demo


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="GharBase one-command demo (nakli kirana data)")
    parser.add_argument("--data", default="./demo-data")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--repo", default=None)
    parser.add_argument("--serve", action="store_true",
                        help="smoke test ke baad server chalta rakho")
    args = parser.parse_args(argv)

    print("Kadham 1/3 — Doctor (machine jaanch)")
    rc = doctor.main(["--data", args.data, "--port", str(args.port),
                      "--create"])
    if rc != 0:
        print("Doctor FAIL hai — upar ki Hindi guidance se theek karo, "
              "demo aage nahi badhega.", file=sys.stderr)
        return rc

    print("\nKadham 2/3 — Demo data load (nakli kirana)")
    try:
        result = load_demo.load_demo(args.data, repo=args.repo)
    except load_demo.DemoLoadError as exc:
        print(f"Ruka / refused: {exc}", file=sys.stderr)
        return 2
    print(f"  Status: {result['status']} · rows: {result['counts']}")

    print("\nKadham 3/3 — Asli server chalu karke health check")
    repo_path = load_demo.find_repo(args.repo)
    sys.path.insert(0, str(repo_path))
    from gharbase.app import GharBaseApp

    app = GharBaseApp(args.data, host="127.0.0.1", port=args.port)
    app.start()
    try:
        with urllib.request.urlopen(
                f"{app.url}/api/v1/health", timeout=5) as resp:
            envelope = json.loads(resp.read().decode("utf-8"))
            health = envelope.get("data", envelope)
        print(f"  Health: HTTP 200 · status={health.get('status')} · "
              f"service={health.get('service')}")
        print(f"  Dashboard: {app.url}/  (sirf isi machine par khulta hai)")
        if health.get("status") != "ok":
            print("Health theek nahi aaya — demo FAIL.", file=sys.stderr)
            return 1
        if args.serve:
            print("\nServer chal raha hai. Band karne ke liye Ctrl+C dabao.")
            print("Yaad rakho: ye DEMO hai, data nakli hai. Pehla admin "
                  "banana ho to server console wala setup token lagega — "
                  "pilot checklist (PILOT-CHECKLIST-hi.md) dekho.")
            try:
                import time
                while True:
                    time.sleep(3600)
            except KeyboardInterrupt:
                print("\nBand kiya gaya. Demo data folder waisa ka waisa "
                      "hai — dobara chalane par wahi nakli data milega.")
    finally:
        app.stop()
        app.close()
    print("\nDemo PASS: doctor theek, nakli data load, server health ok.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
