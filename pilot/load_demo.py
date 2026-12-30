#!/usr/bin/env python3
"""Kirana demo dataset loader — sirf NAKLI (fake) data, pilot dikhane ke liye.

Bundled kirana template (demo-template/kirana-dukaan/) ki schema + seed
canonical GharBase app ke TableAPI se <data>/gharbase.db me dalta hai,
permissions schema jaisi lagata hai, aur verify karta hai:
  - admin ko saari tables/rows dikhti hain
  - bina login (anonymous) ko products dikhta hai
  - bina login ko udhaar_khata NAHI dikhta (privacy check)

Suraksha niyam:
  - Seed me fake_data=true na ho to loader ruk jata hai.
  - Tables pehle se hon aur rows seed se alag hon to loader kuch nahi
    badalta (asli data ho sakta hai) — naya khaali data folder use karo.
  - Kuch delete/overwrite kabhi nahi hota.

Usage:
    python3 load_demo.py --data ./demo-data
    python3 load_demo.py --data ./demo-data   # repo = parent folder
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
# Task 41 merge: pilot/ lives inside the canonical repo; the demo
# template is the repo's own kirana template (single source, no copy).
DEFAULT_TEMPLATE = HERE / ".." / "templates" / "kirana-dukaan"
REPO_CANDIDATES = [
    HERE / "..",
    HERE / "repo",
]


class DemoLoadError(Exception):
    """Hindi guidance ke saath rukawat."""


def _valid_path(value, what: str) -> Path:
    # Fuzz round 32: an absurd path shape leaked raw
    # TypeError/OSError/UnicodeEncodeError (with the whole 100k
    # path echoed) instead of the typed Hindi refusal.
    if isinstance(value, (str, os.PathLike)):
        try:
            text = os.fspath(value)
        except Exception:
            text = None
        if isinstance(text, str) and text and len(text) <= 4096:
            try:
                text.encode("utf-8")
            except UnicodeEncodeError:
                text = None
            else:
                return Path(text)
    raise DemoLoadError(
        f"{what} ka rasta sahi nahi hai — folder ka sahi path do.")


def find_repo(explicit: str | None = None) -> Path:
    candidates = []
    if explicit is not None and explicit != "":
        candidates.append(_valid_path(explicit, "Repo"))
    env_repo = os.environ.get("GHARBASE_REPO")
    if env_repo:
        try:
            candidates.append(_valid_path(env_repo, "Repo"))
        except DemoLoadError:
            pass  # absurd env shape: fall through to candidates
    candidates.extend(REPO_CANDIDATES)
    for cand in candidates:
        cand = cand.resolve()
        if (cand / "gharbase" / "table_api.py").is_file():
            return cand
    raise DemoLoadError(
        "GharBase ka canonical repo nahi mila. --repo se us folder ka rasta "
        "do jisme gharbase/ folder hai (Wave 4 canonical repo). "
        "Bina asli app code ke demo load nahi hoga — nakli copy nahi banegi.")


def load_template(template_dir: Path) -> tuple[dict, dict]:
    template_dir = _valid_path(template_dir, "Template")
    try:
        schema = json.loads(
            (template_dir / "schema.json").read_text("utf-8"))
        seed = json.loads(
            (template_dir / "seed.json").read_text("utf-8"))
    except (OSError, ValueError) as exc:
        raise DemoLoadError(
            "Template ki schema/seed file nahi padh paya — "
            "sahi template folder chuno.") from exc
    if not isinstance(schema, dict) or not isinstance(seed, dict):
        raise DemoLoadError(
            "Template ki schema/seed sahi shape me nahi hai — "
            "loader ruk gaya.")
    if seed.get("fake_data") is not True:
        raise DemoLoadError(
            "Seed data par fake_data=true nahi hai — loader ruk gaya. "
            "Pilot demo me sirf saaf taur par nakli data chalega.")
    rows_by_table = seed.get("rows", {})
    if not isinstance(rows_by_table, dict):
        raise DemoLoadError(
            "Seed rows sahi shape me nahi hain — loader ruk gaya.")
    for table, rows in rows_by_table.items():
        if not isinstance(rows, list):
            raise DemoLoadError(
                "Seed rows sahi shape me nahi hain — loader ruk gaya.")
        for row in rows:
            if not isinstance(row, dict):
                raise DemoLoadError(
                    "Seed row sahi shape me nahi hai — loader ruk gaya.")
            phone = str(row.get("customer_phone", row.get("phone", "")))
            if phone and not phone.startswith("90000000"):
                raise DemoLoadError(
                    f"{table} me phone {phone!r} demo wala nahi lagta — "
                    "loader ruk gaya. Asli phone number demo me mat dalo.")
    return schema, seed


def load_demo(data_dir: str | Path, repo: str | None = None,
              template_dir: str | Path = DEFAULT_TEMPLATE) -> dict:
    repo_path = find_repo(repo)
    sys.path.insert(0, str(repo_path))
    from gharbase.table_api import Actor, PermissionDenied, TableAPI

    schema, seed = load_template(_valid_path(template_dir, "Template"))
    data_path = _valid_path(data_dir, "Data")
    # Audit22 platform L4 (same shape as start_pilot): never
    # follow a symlinked data dir and chmod/fill its target.
    if data_path.is_symlink():
        raise DemoLoadError(
            "Data ka rasta ek link (symlink) hai — asli folder "
            "ka rasta do, link ke peeche wala folder nahi "
            "chhua jayega.")
    data_path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(data_path, 0o700)
    except OSError:
        pass
    db_path = data_path / "gharbase.db"

    admin = Actor(user_id="demo-admin", role="admin")
    anon = Actor()
    expected = {t: len(rows) for t, rows in seed["rows"].items()}

    api = TableAPI(str(db_path))
    try:
        existing = set(api.list_tables(admin))
        wanted = {t["name"] for t in schema["tables"]}
        if existing & wanted:
            counts = {t: len(api.list_rows(t, admin, limit=1000)["rows"])
                      for t in sorted(existing & wanted)}
            if counts == {t: expected[t] for t in counts} and \
                    existing >= wanted:
                return {"status": "already_loaded", "counts": counts,
                        "db": str(db_path)}
            raise DemoLoadError(
                f"Data folder {data_path} me pehle se tables hain aur rows "
                f"demo seed se alag hain ({counts}). Loader kuch nahi "
                "badlega — asli data ho sakta hai. Demo ke liye naya "
                "khaali folder chuno, jaise --data ./demo-data-2.")

        for table in schema["tables"]:
            # Pass every Column key through (incl. Task 110 reference /
            # on_delete): stripping them would silently drop relations.
            columns = [dict(c) for c in table["columns"]]
            api.create_table(table["name"], columns, admin)
            perms = table["permissions"]
            api.set_permissions(
                table["name"], admin,
                read_rule=perms["read_rule"],
                write_rule=perms["write_rule"],
                owner_only=perms["owner_only"])
        # Schema order, not seed-dict order: master rows (grahak,
        # products) must exist before child rows reference them.
        for table in schema["tables"]:
            for row in seed["rows"][table["name"]]:
                api.insert(table["name"], dict(row), admin)

        counts = {t: len(api.list_rows(t, admin, limit=1000)["rows"])
                  for t in sorted(expected)}
        if counts != expected:
            raise DemoLoadError(
                f"Row count mismatch: mila {counts}, chahiye tha {expected}.")
        # Privacy verification — ye fail ho to demo dikhana hi nahi hai.
        public_products = len(
            api.list_rows("products", anon, limit=1000)["rows"])
        if public_products != expected["products"]:
            raise DemoLoadError(
                "Bina login products nahi dikh raha — permission gadbad hai.")
        try:
            api.list_rows("udhaar_khata", anon, limit=10)
        except PermissionDenied:
            udhaar_private = True
        else:
            raise DemoLoadError(
                "KHATRA: bina login udhaar_khata dikh gaya! Demo roko, "
                "permission theek kiye bina pilot ko mat dikhao.")
        return {"status": "loaded", "counts": counts, "db": str(db_path),
                "public_products": public_products,
                "udhaar_private": udhaar_private}
    finally:
        api.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Kirana demo (nakli data) load karo")
    parser.add_argument("--data", default="./demo-data")
    parser.add_argument("--repo", default=None,
                        help="canonical repo ka rasta (default: khud dhundhega)")
    parser.add_argument("--template", default=str(DEFAULT_TEMPLATE))
    args = parser.parse_args(argv)
    try:
        result = load_demo(args.data, repo=args.repo,
                           template_dir=args.template)
    except DemoLoadError as exc:
        print(f"Ruka / refused: {exc}", file=sys.stderr)
        return 2
    print("Demo data (100% NAKLI — koi asli graahak/dukaan nahi):")
    for table, n in result["counts"].items():
        print(f"  {table}: {n} rows")
    print(f"Status: {result['status']} · DB: {result['db']}")
    if result["status"] == "loaded":
        print(f"Privacy check PASS: bina login products "
              f"({result['public_products']} rows) dikhta hai, "
              "udhaar_khata nahi dikhta.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
