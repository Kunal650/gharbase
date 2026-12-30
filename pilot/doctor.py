#!/usr/bin/env python3
"""GharBase pilot doctor — install se pehle machine check (stdlib only).

Checks: Python version, SQLite, port free hai ya nahi, data-folder
permission, disk space. Har FAIL/WARN ke saath Hindi me kya karna hai,
wo bhi likha aata hai. Ye script kuch install nahi karti, internet
nahi chahiye, aur --create diye bina koi folder bhi nahi banati.

Usage:
    python3 doctor.py                      # default data ./data, port 8765
    python3 doctor.py --data ./data --port 8765 --create
    python3 doctor.py --json               # machine-readable result

Exit code: 0 = koi FAIL nahi (WARN chal sakta hai), 1 = kam se kam ek FAIL.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import sqlite3
import stat
import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

MIN_PYTHON = (3, 11)
DEFAULT_PORT = 8765
DEFAULT_HOST = "127.0.0.1"
FAIL_FREE_MB = 200      # isse kam khaali jagah = FAIL
WARN_FREE_MB = 1024     # isse kam = WARN (backup ke liye jagah chahiye)

# Fuzz round 30: the doctor is the first thing a non-expert runs.
# Absurd shapes (wrong types, empty/surrogate/overlong host or
# data-dir, NaN free space) are a FAIL check with bounded,
# encodable detail -- never a raw traceback, never a PASS for a
# folder/host that cannot actually be used, and never an
# unbounded echo of the caller's value into the report/JSON.
def _bounded(value, cap: int = 120) -> str:
    text = value if isinstance(value, str) else repr(value)
    return text.encode("utf-8", "replace").decode("utf-8")[:cap]


def _valid_host(host) -> bool:
    return isinstance(host, str) and bool(host.strip()) \
        and len(host) <= 253 \
        and not any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7f
                    for ch in host) \
        and _bounded(host, 253) == host


def _valid_data_dir(data_dir):
    """Return the Path, or None for an unusable shape."""
    if isinstance(data_dir, Path):
        text = str(data_dir)
    elif isinstance(data_dir, str):
        text = data_dir
    else:
        return None
    if not text.strip() or len(text) > 4096 \
            or "\x00" in text or _bounded(text, 4096) != text \
            or any(len(part) > 255 for part in Path(text).parts):
        return None
    return Path(text)


@dataclass
class Check:
    name: str
    status: str          # "PASS" | "WARN" | "FAIL"
    detail: str
    guidance_hi: str = ""  # FAIL/WARN par Hindi me agla kadam


def check_python(version: tuple[int, int] | None = None) -> Check:
    if version is None:
        version = (sys.version_info.major, sys.version_info.minor)
    if not isinstance(version, (tuple, list)) \
            or not 2 <= len(version) <= 3 \
            or any(isinstance(x, bool) or not isinstance(x, int)
                   or not 0 <= x <= 999 for x in version):
        return Check(
            "python", "FAIL",
            f"Python version {_bounded(version)} samajh nahi aaya",
            "Python ka naya version (3.11 ya usse upar) install karo: "
            "python.org se download karo, phir ye doctor dobara chalao.")
    v = tuple(version)
    shown = ".".join(str(x) for x in v)
    if v >= MIN_PYTHON:
        return Check("python", "PASS", f"Python {shown} (>= 3.11 chahiye tha)")
    return Check(
        "python", "FAIL", f"Python {shown} purana hai, 3.11+ chahiye",
        "Python ka naya version (3.11 ya usse upar) install karo: "
        "python.org se download karo, ya Linux par "
        "'sudo apt install python3.11' chalao. Phir ye doctor dobara chalao.")


def check_sqlite() -> Check:
    try:
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE t (x INTEGER)")
        conn.close()
    except Exception as exc:  # noqa: BLE001 - doctor ko wajah batani hai
        return Check(
            "sqlite", "FAIL", f"SQLite kaam nahi kar raha: {_bounded(exc)}",
            "Python ke saath SQLite aam taur par aata hai. Agar nahi aa raha, "
            "to Python dobara install karo (python.org wala version). "
            "Data isi me rehta hai, iske bina GharBase nahi chalega.")
    return Check("sqlite", "PASS", f"SQLite {sqlite3.sqlite_version} theek hai")


def check_port(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT) -> Check:
    if not _valid_host(host):
        return Check(
            "port", "FAIL", f"Host {_bounded(host)} sahi nahi hai",
            "Pilot me host 127.0.0.1 rakho. Doctor ko "
            "--host 127.0.0.1 dekar dobara chalao.")
    if isinstance(port, bool) or not isinstance(port, int) \
            or not (1 <= port <= 65535):
        return Check(
            "port", "FAIL", f"Port {_bounded(port)} galat hai (1-65535 hona chahiye)",
            "Port 1024 se 65535 ke beech ka koi number chuno, jaise 8765. "
            "Doctor ko --port 8765 dekar dobara chalao.")
    if port < 1024:
        return Check(
            "port", "WARN", f"Port {port} system port hai (<1024)",
            "1024 se neeche ke port ke liye aksar admin/root permission "
            "chahiye hoti hai. Pilot ke liye 8765 jaisa bada port use karo.")
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    # Server bhi allow_reuse_address use karta hai; iske bina band hue
    # purane server ka TIME_WAIT jhootha FAIL deta hai. Chal raha
    # server phir bhi FAIL dega (listen ho raha port reuse nahi hota).
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((host, port))
    except OSError as exc:
        return Check(
            "port", "FAIL", f"Port {port} ({host}) khaali nahi hai: {exc}",
            f"Is port par pehle se kuch chal raha hai (shayad purana "
            f"GharBase). Ya to use band karo, ya doosra port chuno: "
            f"doctor aur server dono ko --port "
            f"{port + 1 if port < 65535 else 8765} do.")
    finally:
        sock.close()
    return Check("port", "PASS",
                 f"Port {port} ({_bounded(host)}) khaali hai")


def check_host(host: str = DEFAULT_HOST) -> Check:
    if not _valid_host(host):
        return Check(
            "host", "FAIL", f"Host {_bounded(host)} sahi nahi hai",
            "Pilot me host 127.0.0.1 rakho. Doctor ko "
            "--host 127.0.0.1 dekar dobara chalao.")
    if host in ("127.0.0.1", "localhost", "::1"):
        return Check("host", "PASS",
                     f"Host {host} sirf isi machine par khulega (surakshit)")
    return Check(
        "host", "WARN",
        f"Host {_bounded(host)} loopback nahi hai — network par khulega",
        "Pilot me pehle 127.0.0.1 par hi chalao. LAN/internet par kholne se "
        "pehle strong admin password aur HTTPS zaroor lagao; bina inke "
        "data doosron ko dikh sakta hai.")


def check_data_dir(data_dir: str | Path, create: bool = False) -> Check:
    path = _valid_data_dir(data_dir)
    if path is None:
        return Check(
            "data_dir", "FAIL",
            f"Data folder {_bounded(data_dir)} sahi nahi hai",
            "Apne home folder ke andar ki jagah chuno, jaise "
            "--data ~/gharbase-data, aur doctor dobara chalao.")
    # Audit22 platform L4 (same shape as start_pilot): a
    # symlinked data dir is a FAIL, never probed/chmodded
    # through the link. Parent components may be links.
    if path.is_symlink():
        return Check(
            "data_dir", "FAIL",
            f"{_bounded(path)} ek link (symlink) hai, asli folder nahi",
            "Data ke liye asli folder ka rasta do, jaise "
            "--data ./gharbase-data. Link ke peeche wala folder "
            "nahi chhua jayega.")
    if path.exists() and not path.is_dir():
        return Check(
            "data_dir", "FAIL", f"{_bounded(path)} ek file hai, folder nahi",
            "Data ke liye ek folder chahiye. Koi doosra naam chuno, "
            "jaise --data ./gharbase-data, aur doctor dobara chalao. "
            "Us file ko mat chhedo — wo kisi aur kaam ki ho sakti hai.")
    if not path.exists():
        if create:
            try:
                path.mkdir(parents=True)
                os.chmod(path, 0o700)
            except OSError as exc:
                return Check(
                    "data_dir", "FAIL", f"Folder {_bounded(path)} ban nahi paya: {_bounded(exc)}",
                    "Jis jagah folder bana rahe ho, wahan likhne ki "
                    "permission nahi hai. Apne home folder ke andar ki "
                    "jagah chuno, jaise --data ~/gharbase-data.")
            return Check("data_dir", "PASS",
                         f"Data folder {_bounded(path)} ban gaya (permission 700)")
        parent = path.parent if str(path.parent) else Path(".")
        if parent.exists() and os.access(parent, os.W_OK):
            return Check(
                "data_dir", "PASS",
                f"Data folder {_bounded(path)} abhi nahi hai, ban jayega "
                "(--create ya server pehli baar chalane par)")
        return Check(
            "data_dir", "FAIL",
            f"Data folder {_bounded(path)} ban nahi sakta (parent me likhne ki "
            "permission nahi)",
            "Apne home folder ke andar ki jagah chuno, jaise "
            "--data ~/gharbase-data, aur doctor dobara chalao.")
    # Folder hai: likh kar dekho (probe file bana kar hata do).
    try:
        fd, probe = tempfile.mkstemp(prefix=".doctor-probe-", dir=str(path))
        os.close(fd)
        os.unlink(probe)
    except OSError as exc:
        return Check(
            "data_dir", "FAIL", f"Data folder {_bounded(path)} me likh nahi sakte: {_bounded(exc)}",
            "Folder ki permission theek karo (Linux: "
            f"'chmod 700 {_bounded(path)}' aur malik aap khud ho ye pakka karo), "
            "ya koi doosra folder chuno: --data ~/gharbase-data.")
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        return Check(
            "data_dir", "WARN",
            f"Data folder {_bounded(path)} ki permission {mode:o} hai — "
            "doosre users bhi padh sakte hain",
            "Data folder sirf aapke liye hona chahiye. Linux/Mac par "
            f"'chmod 700 {_bounded(path)}' chalao. Windows par folder Properties > "
            "Security me sirf apna user rakho.")
    return Check("data_dir", "PASS",
                 f"Data folder {_bounded(path)} likhne layak hai (permission {mode:o})")


def check_disk(data_dir: str | Path,
               free_bytes: int | None = None) -> Check:
    if free_bytes is not None and (
            isinstance(free_bytes, bool)
            or not isinstance(free_bytes, int)
            or not 0 <= free_bytes <= 2 ** 63 - 1):
        return Check(
            "disk", "FAIL",
            f"Disk space {_bounded(free_bytes)} samajh nahi aaya",
            "Data folder ki jagah badal kar dekho "
            "(--data ~/gharbase-data). Agar phir bhi aaye, to disk "
            "me kuch gadbad hai — pehle wo theek karo.")
    if free_bytes is None:
        anchor = _valid_data_dir(data_dir)
        if anchor is None:
            return Check(
                "disk", "FAIL",
                f"Data folder {_bounded(data_dir)} sahi nahi hai",
                "Apne home folder ke andar ki jagah chuno, jaise "
                "--data ~/gharbase-data, aur doctor dobara chalao.")
        while not anchor.exists() and anchor.parent != anchor:
            anchor = anchor.parent
        try:
            free_bytes = shutil.disk_usage(anchor).free
        except OSError as exc:
            return Check(
                "disk", "FAIL", f"Disk space padh nahi paye: {_bounded(exc)}",
                "Data folder ki jagah badal kar dekho "
                "(--data ~/gharbase-data). Agar phir bhi aaye, to disk "
                "me kuch gadbad hai — pehle wo theek karo.")
    free_mb = free_bytes // (1024 * 1024)
    if free_mb < FAIL_FREE_MB:
        return Check(
            "disk", "FAIL",
            f"Sirf {free_mb} MB khaali hai (kam se kam {FAIL_FREE_MB} MB chahiye)",
            "Disk bhari hui hai. Kuch purani files hatao ya doosri disk "
            "par data folder rakho. Jagah kam hogi to backup aur data "
            "dono atak sakte hain — pilot shuru mat karo.")
    if free_mb < WARN_FREE_MB:
        return Check(
            "disk", "WARN",
            f"{free_mb} MB khaali hai (1 GB se kam)",
            "Chal jayega, lekin backup ke liye jagah tang padegi. "
            "Ho sake to 1 GB se zyada khaali karo, aur backup ki copy "
            "doosri jagah (pen drive/doosra folder) rakho.")
    return Check("disk", "PASS", f"{free_mb} MB khaali jagah hai")


def run_checks(data_dir: str | Path = "./data", host: str = DEFAULT_HOST,
               port: int = DEFAULT_PORT, create: bool = False) -> list[Check]:
    return [
        check_python(),
        check_sqlite(),
        check_host(host),
        check_port(host, port),
        check_data_dir(data_dir, create=create),
        check_disk(data_dir),
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="GharBase pilot doctor — machine check, Hindi guidance ke saath")
    parser.add_argument("--data", default="./data",
                        help="data folder (default ./data)")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--create", action="store_true",
                        help="data folder na ho to bana do (permission 700)")
    parser.add_argument("--json", action="store_true",
                        help="result JSON me do")
    args = parser.parse_args(argv)

    checks = run_checks(args.data, host=args.host, port=args.port,
                        create=args.create)
    failed = [c for c in checks if c.status == "FAIL"]
    warned = [c for c in checks if c.status == "WARN"]

    if args.json:
        print(json.dumps(
            {"ok": not failed,
             "checks": [asdict(c) for c in checks]},
            ensure_ascii=False, indent=2))
    else:
        print("GharBase Doctor — pilot se pehle ki jaanch")
        print("=" * 46)
        for c in checks:
            print(f"[{c.status}] {c.name}: {c.detail}")
            if c.guidance_hi:
                print(f"       Kya karo: {c.guidance_hi}")
        print("=" * 46)
        if failed:
            print(f"Natija: {len(failed)} FAIL — upar wali Hindi guidance "
                  "se theek karo, phir doctor dobara chalao. "
                  "Abhi pilot shuru mat karo.")
        elif warned:
            print(f"Natija: PASS ({len(warned)} WARN) — pilot chal sakta "
                  "hai, lekin WARN wali baaton ka dhyan rakho.")
        else:
            print("Natija: Sab PASS — machine pilot ke liye taiyaar hai.")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
