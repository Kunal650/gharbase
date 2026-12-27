"""One-command CLI: python -m gharbase serve --data ./data

Adapted from Wave 2 Task 10 __main__.py; serve now starts the integrated
app (Task 17) and prints the one-time first-admin setup token locally.
"""

from __future__ import annotations

import argparse
import errno
import getpass
import logging
import shutil
import sqlite3
import sys

from . import __version__
from .app import BACKUP_EXCLUDES, restore_with_session_revoke, serve
from .backup import BackupError, create_backup
from .backup_copy import BackupCopyError, copy_backup
from .encrypted_backup import (MAGIC as ENC_MAGIC,
                               create_encrypted_backup,
                               decrypt_backup_file, libsodium_status)
from .config import ConfigError, is_loopback_host
from .proxy import ProxyConfigError


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="gharbase",
        description="GharBase — ek laptop, pura cloud. Hindi-first self-hosted backend.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="server chalao / start the server")
    p_serve.add_argument("--data", default="./data",
                         help="data folder (default ./data)")
    p_serve.add_argument("--host", default=None,
                         help="bind host (default 127.0.0.1; LAN/public needs "
                              "strong admin password)")
    p_serve.add_argument("--port", type=int, default=None,
                         help="port (default 8765)")
    p_serve.add_argument("--secure-cookies", action="store_true",
                         help="Secure cookie flag on (TLS proxy ke peeche)")
    p_serve.add_argument("--tls-cert", default=None,
                         help="TLS certificate PEM (HTTPS seedha yahi se)")
    p_serve.add_argument("--tls-key", default=None, help="TLS key PEM")
    p_serve.add_argument("--trusted-proxy", action="store_true",
                         help="isi machine ke TLS proxy (Caddy/nginx) par "
                              "bharosa karo: domain Host chalega, Secure "
                              "cookie majboori se ON (default: band)")
    p_serve.add_argument("--allowed-host", action="append", default=[],
                         metavar="DOMAIN",
                         help="trusted-proxy ke saath manzoor domain "
                              "(har domain ke liye dobara do; wildcard "
                              "mana hai)")
    p_serve.add_argument("--allow-unsafe-proxy-bind", action="store_true",
                         help="KHATRA: trusted-proxy ke saath non-loopback "
                              "bind ki ijazat (default: mana hai). Sirf tab "
                              "jab firewall se port pakka band ho, warna "
                              "koi proxy bypass karke plain HTTP par aa "
                              "sakta hai")
    p_serve.add_argument("--public-dir", default=None,
                         help="folder with ledger.jsonl + open-books.jsonl "
                              "for the honest board (default: repo public/)")

    # No set-admin-password command: ONE credential system (audit H2).
    # The first admin is created via the setup-token flow on loopback;
    # LAN/public bind then requires that admin's strong password.

    p_backup = sub.add_parser(
        "backup", help="data ka backup banao (plain .zip, ya --encrypted "
                       "se password wala .gbenc)")
    p_backup.add_argument("--data", default="./data",
                          help="data folder (default ./data)")
    p_backup.add_argument("--out", required=True,
                          help="output file (.zip ya .gbenc)")
    p_backup.add_argument("--encrypted", action="store_true",
                          help="password se encrypt karo (kam se kam 12 "
                               "akshar; password kho gaya to backup "
                               "hamesha ke liye gaya, koi recovery nahi)")

    p_restore = sub.add_parser(
        "restore", help="backup (.zip ya encrypted .gbenc) ko naye "
                        "(khaali) data folder me restore karo")
    p_restore.add_argument("--backup", required=True,
                           help="backup .zip/.gbenc path")
    p_restore.add_argument("--data", required=True,
                           help="naya/khaali data folder (overwrite kabhi nahi)")

    p_copy = sub.add_parser(
        "backup-copy", help="backup ki dusri copy USB/dusri disk/"
                            "dusre folder me rakho (hash jaanch ke saath)")
    p_copy.add_argument("--backup", required=True,
                        help="backup .zip/.gbenc path")
    p_copy.add_argument("--to", required=True,
                        help="dusra folder (USB/dusri disk), operator "
                             "khud chune")
    p_copy.add_argument("--keep", type=int, default=7,
                        help="dusre folder me kitni nayi copies rakhe "
                             "(1-100, default 7)")

    p_doctor = sub.add_parser(
        "doctor", help="Python/SQLite/disk check karo")
    p_doctor.add_argument("--data", default="./data",
                          help="data folder jiska disk check karna hai "
                               "(default ./data)")
    sub.add_parser("version", help="version dikhao")

    args = parser.parse_args(argv)
    try:
        if args.command == "version":
            print(f"GharBase {__version__}")
            return 0
        if args.command == "doctor":
            ok = sys.version_info >= (3, 11)
            print(f"Python {sys.version.split()[0]} — "
                  f"{'theek hai' if ok else '3.11+ chahiye'}")
            print(f"SQLite {sqlite3.sqlite_version} — theek hai")
            # Task 56: purana laptop = bhari disk. Doctor must say so
            # BEFORE the first backup/insert fails. Thresholds match
            # pilot/doctor.py (FAIL <200 MB, WARN <1 GB).
            from pathlib import Path as _Path
            anchor = _Path(args.data)
            while not anchor.exists() and anchor.parent != anchor:
                anchor = anchor.parent
            try:
                free_mb = shutil.disk_usage(anchor).free // (1024 * 1024)
            except OSError as exc:
                print(f"Disk space padh nahi paye: {exc}")
                return 1
            if free_mb < 200:
                print(f"Disk: sirf {free_mb} MB khaali hai — BAHUT KAM. "
                      "Kuch purani files hatao, warna data/backup atak "
                      "jayega.")
                ok = False
            elif free_mb < 1024:
                print(f"Disk: {free_mb} MB khaali hai — chal jayega, "
                      "lekin backup ke liye tang padega. Ho sake to "
                      "1 GB se zyada khaali karo.")
            else:
                print(f"Disk: {free_mb} MB khaali hai — theek hai")
            enc = libsodium_status()
            if enc["available"]:
                print(f"Encrypted backup: uplabdh hai (libsodium "
                      f"{enc['version']}). Password kho gaya to backup "
                      "hamesha ke liye gaya.")
            else:
                print("Encrypted backup: is machine par uplabdh NAHI hai "
                      "(libsodium nahi mila). Plain backup encrypted "
                      "nahi hota — use private jagah rakho.")
            print("Internet ki zaroorat nahi / no internet needed.")
            return 0 if ok else 1
        if args.command == "backup":
            from pathlib import Path as _P
            data = _P(args.data)
            db = data / "gharbase.db"
            if args.encrypted:
                print("Dhyan do: ye backup password se encrypted hoga. "
                      "Password kho gaya to backup hamesha ke liye gaya "
                      "— koi recovery nahi hai. Password kahin "
                      "surakshit likhkar rakho.")
                password = getpass.getpass(
                    "Backup password (kam se kam 12 akshar): ")
                again = getpass.getpass("Password dobara likho: ")
                if password != again:
                    print("Ruka / refused: dono password alag hain. "
                          "Kuch nahi banaya gaya.", file=sys.stderr)
                    return 2
                info = create_encrypted_backup(
                    data, db, args.out, password, exclude=BACKUP_EXCLUDES)
                print(f"Encrypted backup ban gaya: {args.out} "
                      f"({info['manifest_file_count']} files). "
                      "Password surakshit rakho.")
            else:
                manifest = create_backup(data, db, args.out,
                                         exclude=BACKUP_EXCLUDES)
                print("WARNING: backup encrypted NAHI hai. Ye file "
                      "jiske paas gayi, uske paas pura data gaya. "
                      "Private jagah rakho.", file=sys.stderr)
                print(f"Backup ban gaya: {args.out} "
                      f"({manifest['file_count']} files).")
            return 0
        if args.command == "backup-copy":
            report = copy_backup(args.backup, args.to, keep=args.keep)
            if report["already_present"]:
                print(f"Dusri copy pehle se hai aur hash milta hai: "
                      f"{report['destination']}")
            else:
                print(f"Dusri copy ban gayi aur hash se jaanchi gayi: "
                      f"{report['destination']} ({report['bytes']} bytes)")
            if report["pruned"]:
                print(f"Purani copies hatayi gayin: "
                      f"{', '.join(report['pruned'])}")
            print("Dhyan do: plain backup encrypted NAHI hai — dusri "
                  "copy bhi private jagah rakho. Asli backup waisa "
                  "ka waisa hai, kuch mita nahi.")
            return 0
        if args.command == "restore":
            backup_path = args.backup
            with open(backup_path, "rb") as fh:
                is_encrypted = fh.read(len(ENC_MAGIC)) == ENC_MAGIC
            temp_plain = None
            try:
                if is_encrypted:
                    print("Ye encrypted backup hai.")
                    password = getpass.getpass("Backup password: ")
                    import os as _os
                    import tempfile as _tf
                    fd, temp_plain = _tf.mkstemp(
                        prefix="gharbase-decrypted-", suffix=".zip")
                    _os.close(fd)
                    decrypt_backup_file(backup_path, temp_plain, password)
                    backup_path = temp_plain
                report = restore_with_session_revoke(backup_path, args.data)
            finally:
                if temp_plain:
                    import os as _os
                    try:
                        _os.unlink(temp_plain)
                    except OSError:
                        pass
            print(f"Restore ho gaya: {report['files_restored']} files, "
                  f"{report['total_bytes']} bytes -> {report['destination']}")
            print("Purane login session band kar diye gaye hain; admin ko "
                  "dobara login karna hoga. Naya server secret apne aap "
                  "banega (config.json backup me nahi hota).")
            print(f"Saari purani API keys bhi band kar di gayi hain "
                  f"({report.get('api_keys_revoked', 0)} keys); zaroorat "
                  "ho to login karke nayi keys banao. Saare MFA "
                  "recovery codes bhi band ho gaye hain; authenticator "
                  "se login karke naye banao. / All restored API keys "
                  "and MFA recovery codes were revoked.")
            return 0
        if args.command == "serve":
            logging.basicConfig(
                level=logging.INFO,
                format="%(asctime)s %(levelname)s %(message)s")
            if args.host and not is_loopback_host(args.host):
                print("Dhyan do: LAN/public bind manga gaya hai.",
                      file=sys.stderr)
            serve(args.data, host=args.host, port=args.port,
                  secure_cookies=args.secure_cookies,
                  tls_cert=args.tls_cert, tls_key=args.tls_key,
                  trusted_proxy=args.trusted_proxy,
                  allowed_hosts=args.allowed_host,
                  allow_unsafe_proxy_bind=args.allow_unsafe_proxy_bind,
                  public_dir=args.public_dir)
            return 0
    except (ConfigError, BackupError, BackupCopyError, ProxyConfigError) as exc:
        print(f"Ruka / refused: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        # Task 56: disk full (serve/restore) = clean Hindi refusal,
        # never a traceback for a non-expert owner.
        if exc.errno in (errno.ENOSPC, errno.EDQUOT):
            print("Ruka / refused: Disk bhar gayi hai. Kuch jagah "
                  "khaali karke phir chalao. Data kharab nahi hua hai. "
                  "/ Disk is full; free some space and try again.",
                  file=sys.stderr)
        else:
            print(f"Ruka / refused: {exc}", file=sys.stderr)
        return 2
    except sqlite3.Error as exc:
        if "disk is full" in str(exc).lower():
            print("Ruka / refused: Disk bhar gayi hai. Kuch jagah "
                  "khaali karke phir chalao. Data kharab nahi hua hai. "
                  "/ Disk is full; free some space and try again.",
                  file=sys.stderr)
        else:
            print(f"Ruka / refused: database gadbar: {exc}",
                  file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
