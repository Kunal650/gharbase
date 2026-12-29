#!/usr/bin/env python3
"""Demo backup -> restore proof dobara chalao (sirf nakli data).

    python3 pilot/restore_proof.py

Temp folder me kirana demo load -> backup -> naya folder restore ->
row count + privacy (udhaar bina login nahi dikhta) verify -> sab saaf.
Asli data isme kabhi nahi aata; kuch publish/push nahi hota.
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import load_demo  # noqa: E402


def run_proof(repo: str | None = None) -> dict:
    repo_path = load_demo.find_repo(repo)
    sys.path.insert(0, str(repo_path))
    from gharbase.backup import create_backup, restore_backup
    from gharbase.table_api import Actor, PermissionDenied, TableAPI

    with tempfile.TemporaryDirectory(prefix="gharbase-restore-proof-") as tmp:
        data = Path(tmp) / "demo-data"
        loaded = load_demo.load_demo(data, repo=repo)
        archive = Path(tmp) / "demo-backup.zip"
        create_backup(data, data / "gharbase.db", archive)
        dest = Path(tmp) / "restored"
        restore_backup(archive, dest)
        admin, anon = Actor(user_id="proof", role="admin"), Actor()
        api = TableAPI(str(dest / "gharbase.db"))
        try:
            counts = {t: len(api.list_rows(t, admin, limit=1000)["rows"])
                      for t in sorted(loaded["counts"])}
            try:
                api.list_rows("udhaar_khata", anon, limit=10)
            except PermissionDenied:
                udhaar_private = True
            else:
                udhaar_private = False
        finally:
            api.close()
    if counts != loaded["counts"]:
        raise RuntimeError(f"Restore count mismatch: {counts} != "
                           f"{loaded['counts']}")
    if not udhaar_private:
        raise RuntimeError("KHATRA: restore ke baad udhaar bina login "
                           "dikh gaya — pilot roko.")
    return {"status": "pass", "counts": counts,
            "udhaar_private": True, "fake_data_only": True}


def main(argv: list[str] | None = None) -> int:
    result = run_proof()
    print("Backup -> restore proof: PASS (sirf nakli demo data)")
    print(f"  Restore ke baad rows: {result['counts']}")
    print("  Udhaar bina login: NAHI dikhta (privacy pass)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
