#!/usr/bin/env python3
"""Pilot success tracker — sirf ginati/haan-na, koi personal data nahi.

    python3 pilot/tracker.py init --file ./pilot-tracker.json --pilot-code PILOT-1
    python3 pilot/tracker.py day --file ./pilot-tracker.json --used yes \
        --parallel-register yes --help-needed no
    python3 pilot/tracker.py event --file ./pilot-tracker.json \
        --kind restore-demo --ok yes
    python3 pilot/tracker.py status --file ./pilot-tracker.json

Safalta ke mapdand pehle se tay hain (checklist): 14-30 din, niyamit
khud istemal, zero unrecovered data loss, restore+export karke dikhaya,
basic kaam bina madad, feedback mila, zero privacy ghatna, parallel
register chalta raha. Beech ka natija beech ka hi likha jayega —
safalta ka jhootha daava kabhi nahi. Naam/phone/udhaar is file me
kabhi mat likho; pilot-code sirf ek code hai.
"""
from __future__ import annotations

import argparse
import json
import re
from datetime import date
from pathlib import Path

_CODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,31}$")
_EVENTS = ("restore-demo", "export-demo", "feedback",
           "data-loss-unrecovered", "privacy-incident")
MIN_DAYS, MAX_DAYS = 14, 30


class TrackerError(Exception):
    pass


def _load(path: Path) -> dict:
    try:
        data = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError) as exc:
        raise TrackerError(f"Tracker file nahi padh paya: {path}") from exc
    if not isinstance(data, dict) or data.get("kind") != "gharbase-pilot-tracker":
        raise TrackerError("Ye GharBase pilot tracker file nahi hai.")
    return data


def _save(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n",
                    "utf-8")


def init_tracker(path, pilot_code: str) -> dict:
    path = Path(path)
    if not _CODE_RE.match(pilot_code or ""):
        raise TrackerError("Pilot-code sirf akshar/ank/'-' ho, naam nahi.")
    if path.exists():
        raise TrackerError("Tracker file pehle se hai — overwrite nahi hoga.")
    data = {"kind": "gharbase-pilot-tracker", "pilot_code": pilot_code,
            "started_on": date.today().isoformat(), "days": [],
            "events": []}
    _save(path, data)
    return data


def add_day(path, used: bool, parallel_register: bool,
            help_needed: bool, on: str | None = None) -> dict:
    path = Path(path)
    data = _load(path)
    day = on or date.today().isoformat()
    try:
        date.fromisoformat(day)
    except ValueError as exc:
        raise TrackerError("Din YYYY-MM-DD me do.") from exc
    if any(d["date"] == day for d in data["days"]):
        raise TrackerError(f"{day} pehle se likha hai — dohra nahi hoga.")
    data["days"].append({"date": day, "used": bool(used),
                         "parallel_register": bool(parallel_register),
                         "help_needed": bool(help_needed)})
    data["days"].sort(key=lambda d: d["date"])
    _save(path, data)
    return data


def add_event(path, kind: str, ok: bool) -> dict:
    if kind not in _EVENTS:
        raise TrackerError(f"Event inme se ho: {', '.join(_EVENTS)}")
    path = Path(path)
    data = _load(path)
    data["events"].append({"date": date.today().isoformat(),
                           "kind": kind, "ok": bool(ok)})
    _save(path, data)
    return data


def verdict(data: dict) -> dict:
    days = data.get("days", [])
    events = data.get("events", [])
    used_days = sum(1 for d in days if d.get("used"))
    checks = {
        "din_14_se_30": MIN_DAYS <= len(days) <= MAX_DAYS,
        "niyammit_istemal": bool(days) and used_days >= (len(days) * 2 + 2) // 3,
        "parallel_register": bool(days) and all(
            d.get("parallel_register") for d in days),
        "bina_madad_basic_kaam": bool(days) and not days[-1].get("help_needed"),
        "restore_dikhaya": any(e["kind"] == "restore-demo" and e["ok"]
                               for e in events),
        "export_dikhaya": any(e["kind"] == "export-demo" and e["ok"]
                              for e in events),
        "feedback_mila": any(e["kind"] == "feedback" and e["ok"]
                             for e in events),
        "zero_unrecovered_loss": not any(
            e["kind"] == "data-loss-unrecovered" for e in events),
        "zero_privacy_ghatna": not any(
            e["kind"] == "privacy-incident" for e in events),
    }
    hard_fail = not checks["zero_unrecovered_loss"] or \
        not checks["zero_privacy_ghatna"]
    if len(days) < MIN_DAYS:
        result = "adhura"  # incomplete — safalta ka daava nahi
    elif hard_fail:
        result = "asafal"
    elif all(checks.values()):
        result = "safal"
    else:
        result = "beech-ka"
    return {"pilot_code": data.get("pilot_code"), "days": len(days),
            "used_days": used_days, "checks": checks, "verdict": result}


def _yes_no(value: str) -> bool:
    if value == "yes":
        return True
    if value == "no":
        return False
    raise argparse.ArgumentTypeError("yes ya no do")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GharBase pilot tracker")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("init", "day", "event", "status"):
        p = sub.add_parser(name)
        p.add_argument("--file", default="./pilot-tracker.json")
        if name == "init":
            p.add_argument("--pilot-code", required=True)
        elif name == "day":
            p.add_argument("--used", type=_yes_no, required=True)
            p.add_argument("--parallel-register", type=_yes_no, required=True)
            p.add_argument("--help-needed", type=_yes_no, required=True)
            p.add_argument("--date", default=None)
        elif name == "event":
            p.add_argument("--kind", choices=_EVENTS, required=True)
            p.add_argument("--ok", type=_yes_no, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            init_tracker(args.file, args.pilot_code)
            print(f"Tracker shuru: {args.file} (code {args.pilot_code})")
        elif args.command == "day":
            add_day(args.file, args.used, args.parallel_register,
                    args.help_needed, args.date)
            print("Din likh gaya.")
        elif args.command == "event":
            add_event(args.file, args.kind, args.ok)
            print("Event likh gaya.")
        else:
            v = verdict(_load(Path(args.file)))
            print(f"Pilot {v['pilot_code']}: {v['days']} din, "
                  f"{v['used_days']} din istemal")
            for key, ok in v["checks"].items():
                print(f"  {'✓' if ok else '✗'} {key}")
            print(f"Natija: {v['verdict']}")
    except TrackerError as exc:
        print(f"Ruka / refused: {exc}")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
