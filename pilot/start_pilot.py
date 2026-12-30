#!/usr/bin/env python3
"""Ek command me pilot taiyaar karo — bina nakli data, bina overwrite.

    python3 pilot/start_pilot.py --data ./pilot-data
    python3 pilot/start_pilot.py --data ./pilot-data --template kirana-dukaan --serve

Kadam: doctor -> khaali folder jaanch (bhara folder = ruk jao, kuch
overwrite/delete nahi) -> template ki sirf schema+permission (seed rows
NAHI) -> khaali tables verify -> backup banao aur alag temp folder me
restore karke proof -> Hindi agle kadam print.

Ye pilot SHURU nahi karta: koi outreach nahi, koi asli user nahi,
consent (CONSENT-AND-CHECKLIST-hi.md) par sign aur boss/Kunal ka
faisla pehle chahiye. Server sirf --serve par chalta hai, 127.0.0.1 par.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import doctor  # noqa: E402
import load_demo  # noqa: E402

_TEMPLATE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")


class PilotStartError(Exception):
    """Hindi guidance ke saath rukawat."""


def _template_dir(repo: Path, name: str) -> Path:
    if not isinstance(name, str) or not _TEMPLATE_RE.match(name):
        raise PilotStartError(
            "Template ka naam sahi nahi hai — sirf chhote akshar, "
            "ank aur '-' chalega, jaise kirana-dukaan.")
    tdir = repo / "templates" / name
    if not (tdir / "schema.json").is_file():
        raise PilotStartError(
            f"Template '{name}' nahi mila. templates/ folder me dekho "
            "kaun se template hain, phir sahi naam do.")
    return tdir


def prepare_pilot(data_dir, template: str = "kirana-dukaan",
                  repo: str | None = None, port: int = 8765) -> dict:
    """Pilot folder taiyaar karo; bhara folder mile to kuch mat badlo."""
    repo_path = load_demo.find_repo(repo)
    sys.path.insert(0, str(repo_path))
    from gharbase.backup import create_backup, restore_backup
    from gharbase.table_api import Actor, PermissionDenied, TableAPI

    data_path = load_demo._valid_path(data_dir, "Data")
    # Audit22 platform L4: a symlinked data dir was followed
    # and its target chmodded 0700 + filled, mirroring the
    # refusal config._validate_data_dir already makes. The
    # final component may not be a link (parent components
    # may -- system temp dirs commonly are). Refuse before
    # doctor/template work touches anything.
    if data_path.is_symlink():
        raise PilotStartError(
            "Data ka rasta ek link (symlink) hai — asli folder "
            "ka rasta do, link ke peeche wala folder nahi "
            "chhua jayega. Pilot ke liye naya khaali folder "
            "chuno, jaise ./pilot-data.")
    if data_path.exists():
        if not data_path.is_dir():
            raise PilotStartError(
                "Data ka rasta folder nahi hai — naya khaali folder ka "
                "rasta do, jaise ./pilot-data.")
        if any(data_path.iterdir()):
            raise PilotStartError(
                f"Folder {data_path} pehle se bhara hai — kuch "
                "overwrite/delete nahi hoga (asli data ho sakta hai). "
                "Pilot ke liye naya khaali folder chuno.")
    tdir = _template_dir(repo_path, template)
    try:
        schema = json.loads((tdir / "schema.json").read_text("utf-8"))
    except (OSError, ValueError) as exc:
        raise PilotStartError("Template schema nahi padh paya.") from exc
    tables = schema.get("tables") if isinstance(schema, dict) else None
    if not isinstance(tables, list) or not tables:
        raise PilotStartError("Template schema me tables nahi hain.")

    rc = doctor.main(["--data", str(data_path), "--port", str(port),
                      "--create"])
    if rc != 0:
        raise PilotStartError(
            "Doctor FAIL hai — upar ki Hindi guidance se theek karo, "
            "pilot aage nahi badhega.")
    try:
        os.chmod(data_path, 0o700)
    except OSError:
        pass

    admin = Actor(user_id="pilot-setup", role="admin")
    anon = Actor()
    api = TableAPI(str(data_path / "gharbase.db"))
    try:
        for table in tables:
            api.create_table(table["name"],
                             [dict(c) for c in table["columns"]], admin)
            perms = table["permissions"]
            api.set_permissions(
                table["name"], admin,
                read_rule=perms["read_rule"],
                write_rule=perms["write_rule"],
                owner_only=perms["owner_only"])
        counts = {}
        private_checked = []
        for table in tables:
            name = table["name"]
            counts[name] = len(api.list_rows(name, admin, limit=10)["rows"])
            if table["permissions"]["read_rule"] != "public":
                try:
                    api.list_rows(name, anon, limit=10)
                except PermissionDenied:
                    private_checked.append(name)
                else:
                    raise PilotStartError(
                        f"KHATRA: bina login '{name}' dikh gaya — "
                        "permission theek kiye bina pilot mat chalao.")
        if any(counts.values()):
            raise PilotStartError(
                f"Nayi tables khaali nahi hain ({counts}) — ruk gaya.")
    finally:
        api.close()

    # Backup -> restore proof, pilot ke saamne dobara karne layak.
    with tempfile.TemporaryDirectory(prefix="gharbase-pilot-proof-") as tmp:
        archive = Path(tmp) / "pilot-empty-backup.zip"
        create_backup(data_path, data_path / "gharbase.db", archive)
        dest = Path(tmp) / "restored"
        restore_backup(archive, dest)
        api2 = TableAPI(str(dest / "gharbase.db"))
        try:
            restored = sorted(api2.list_tables(admin))
        finally:
            api2.close()
    expected = sorted(t["name"] for t in tables)
    if restored != expected:
        raise PilotStartError(
            f"Restore proof FAIL: tables {restored}, chahiye {expected}.")

    manifest = {
        "kind": "gharbase-pilot-prepared",
        "template": template,
        "prepared_on": date.today().isoformat(),
        "tables": expected,
        "rows": 0,
        "seed_data_loaded": False,
        "restore_proof": "pass",
        "status": "prepared_not_started",
        "note": ("Consent sign + boss/Kunal faisla ke bina pilot shuru "
                 "nahi. Parallel register rakho. Sensitive data mana hai."),
    }
    (data_path / "pilot-manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", "utf-8")
    return {**manifest, "data": str(data_path),
            "private_checked": private_checked}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="GharBase pilot ek command me taiyaar karo "
                    "(khaali schema, nakli data nahi)")
    parser.add_argument("--data", default="./pilot-data")
    parser.add_argument("--template", default="kirana-dukaan")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--repo", default=None)
    parser.add_argument("--serve", action="store_true",
                        help="taiyaari ke baad server 127.0.0.1 par chalao")
    args = parser.parse_args(argv)
    try:
        result = prepare_pilot(args.data, args.template, args.repo,
                               args.port)
    except (PilotStartError, load_demo.DemoLoadError) as exc:
        print(f"Ruka / refused: {exc}", file=sys.stderr)
        return 2
    print("\nPilot taiyaar hai (shuru NAHI hua):")
    print(f"  Folder: {result['data']} · Template: {result['template']}")
    print(f"  Tables (sab khaali): {', '.join(result['tables'])}")
    print(f"  Private jaanch pass: {', '.join(result['private_checked'])}")
    print("  Backup -> restore proof: PASS")
    print("\nAgle kadam (kram se):")
    print("  1. pilot/CONSENT-AND-CHECKLIST-hi.md print karke sign lo.")
    print("  2. Parallel register/khata saath chalao — band mat karo.")
    print("  3. Aadhaar/PAN/bank/UPI PIN/OTP/password/asli udhaar "
          "data pilot me NAHI dalna.")
    print(f"  4. Server: python3 -m gharbase serve --data {args.data} "
          f"--port {args.port}")
    print("     Pehla admin setup token se pilot khud banayega; "
          "password kisi ko nahi batana.")
    print("  5. Roz ka haal: python3 pilot/tracker.py --help")
    if args.serve:
        repo_path = load_demo.find_repo(args.repo)
        sys.path.insert(0, str(repo_path))
        from gharbase.app import serve
        print(f"\nServer chal raha hai: http://127.0.0.1:{args.port} "
              "(Ctrl+C band)")
        serve(args.data, host="127.0.0.1", port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
