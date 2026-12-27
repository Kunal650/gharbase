"""Scheduled Hindi summary reports for GharBase (Task 118).

A daily/weekly aggregate summary for the admin: table row counts and
new/updated rows in the period, user/file counts, backup status and
job health. Aggregates ONLY, by construction:

- no row contents, no column values, no hidden-column names;
- no user emails/names/ids, no file names, no owner ids;
- table names are admin-created identifiers (allowlist-validated
  before they are quoted into SQL; a registry row that fails the
  allowlist -- e.g. from a restored backup -- is skipped and counted,
  never queried).

The report is written to ``<data>/reports/`` (dir 0700, files 0600,
retention-pruned) for the admin dashboard, and optionally copied to
the LOCAL outbox as an ``.eml`` addressed to the first active admin.
Delivery is local-only on purpose: even when SMTP is configured for
OTP mail, a summary report never leaves the machine by itself --
the operator can read it in the dashboard/outbox and forward it
deliberately. The reports directory is excluded from backups
(app.BACKUP_EXCLUDES): a summary is regenerable, and a restored old
summary must never be mistaken for current truth. The schedule row
itself lives in jobs.db like every other schedule, so it survives
restarts and travels inside backups; its payload is revalidated at
fire time (restored rows are untrusted).
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path

from .table_api import IDENTIFIER_RE

CADENCES = ("daily", "weekly")
PERIOD_HOURS = {"daily": 24, "weekly": 24 * 7}
REPORT_NAME_RE = re.compile(
    r"^gharbase-report-(daily|weekly)-[0-9TZ.\-]+\.(json|txt)$")
MAX_TABLES_IN_REPORT = 200


def _connect_ro(db_path: Path) -> sqlite3.Connection | None:
    if not db_path.is_file():
        return None
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


def _table_aggregates(conn, period_start_iso: str) -> tuple[list[dict], int]:
    tables, skipped = [], 0
    try:
        names = [r["name"] for r in conn.execute(
            'SELECT "name" FROM "gb_tables" ORDER BY "name"')]
    except sqlite3.Error:
        return [], 0
    for name in names[:MAX_TABLES_IN_REPORT]:
        if not isinstance(name, str) or not IDENTIFIER_RE.match(name) \
                or name.startswith("gb_") or name.startswith("sqlite_"):
            skipped += 1
            continue
        quoted = '"' + name.replace('"', '""') + '"'
        try:
            row = conn.execute(
                f"SELECT COUNT(*) AS total, "
                f"SUM(CASE WHEN \"created_at\" >= ? THEN 1 ELSE 0 END) "
                f"AS new_rows, "
                f"SUM(CASE WHEN \"updated_at\" >= ? "
                f"AND \"created_at\" < ? THEN 1 ELSE 0 END) "
                f"AS updated_rows FROM {quoted}",
                (period_start_iso, period_start_iso,
                 period_start_iso)).fetchone()
        except sqlite3.Error:
            skipped += 1
            continue
        tables.append({
            "name": name,
            "total_rows": int(row["total"] or 0),
            "new_rows": int(row["new_rows"] or 0),
            "updated_rows": int(row["updated_rows"] or 0),
        })
    if len(names) > MAX_TABLES_IN_REPORT:
        skipped += len(names) - MAX_TABLES_IN_REPORT
    return tables, skipped


def _user_aggregates(conn, period_start_epoch: float) -> dict:
    out = {"total": 0, "active": 0, "admins": 0, "new_in_period": 0}
    try:
        row = conn.execute(
            "SELECT COUNT(*) AS total, "
            "SUM(is_active) AS active, "
            "SUM(CASE WHEN role='admin' AND is_active=1 THEN 1 ELSE 0 END) "
            "AS admins, "
            "SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS new_users "
            "FROM users", (period_start_epoch,)).fetchone()
    except sqlite3.Error:
        return out
    out = {"total": int(row["total"] or 0),
           "active": int(row["active"] or 0),
           "admins": int(row["admins"] or 0),
           "new_in_period": int(row["new_users"] or 0)}
    return out


def _file_aggregates(data_dir: Path, period_start_iso: str) -> dict:
    out = {"total": 0, "total_bytes": 0, "new_in_period": 0}
    conn = _connect_ro(data_dir / "storage" / "metadata.sqlite3")
    if conn is None:
        return out
    try:
        row = conn.execute(
            "SELECT COUNT(*) AS total, COALESCE(SUM(size),0) AS bytes, "
            "SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS new_files "
            "FROM files", (period_start_iso,)).fetchone()
        out = {"total": int(row["total"] or 0),
               "total_bytes": int(row["bytes"] or 0),
               "new_in_period": int(row["new_files"] or 0)}
    except sqlite3.Error:
        pass
    finally:
        conn.close()
    return out


def _job_aggregates(data_dir: Path) -> dict:
    out = {"queued": 0, "running": 0, "done": 0, "dead": 0}
    conn = _connect_ro(data_dir / "jobs.db")
    if conn is None:
        return out
    try:
        for row in conn.execute(
                "SELECT status, COUNT(*) AS n FROM jobs GROUP BY status"):
            if row["status"] in out:
                out[row["status"]] = int(row["n"])
    except sqlite3.Error:
        pass
    finally:
        conn.close()
    return out


def build_report(*, data_dir: Path, db_path: Path, cadence: str,
                 backup_status: dict, now: datetime | None = None) -> dict:
    """Aggregate-only summary. ``backup_status`` is the app's
    backup_schedule_status() shape; only counts/age/schedule fields
    are copied out of it (never a filename)."""
    if cadence not in CADENCES:
        raise ValueError(f"cadence must be one of {CADENCES}")
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    period_start = now - timedelta(hours=PERIOD_HOURS[cadence])
    start_iso = period_start.isoformat(timespec="microseconds")

    tables, skipped = [], 0
    users = {"total": 0, "active": 0, "admins": 0, "new_in_period": 0}
    conn = _connect_ro(db_path)
    if conn is not None:
        try:
            tables, skipped = _table_aggregates(conn, start_iso)
            users = _user_aggregates(conn, period_start.timestamp())
        finally:
            conn.close()

    last_backup = backup_status.get("last_backup") or {}
    last_backup_age_hours = None
    if last_backup.get("created_at"):
        try:
            made = datetime.fromisoformat(last_backup["created_at"])
            last_backup_age_hours = round(
                (now - made).total_seconds() / 3600, 1)
        except ValueError:
            last_backup_age_hours = None
    report = {
        "kind": "summary",
        "cadence": cadence,
        "generated_at": now.isoformat(timespec="seconds"),
        "period_start": period_start.isoformat(timespec="seconds"),
        "period_hours": PERIOD_HOURS[cadence],
        "tables": tables,
        "tables_skipped": skipped,
        "totals": {
            "tables": len(tables),
            "rows": sum(t["total_rows"] for t in tables),
            "new_rows": sum(t["new_rows"] for t in tables),
            "updated_rows": sum(t["updated_rows"] for t in tables),
        },
        "users": users,
        "files": _file_aggregates(data_dir, start_iso),
        "jobs": _job_aggregates(data_dir),
        "backup": {
            "schedule_enabled": bool(backup_status.get("enabled")),
            "schedule_cadence": backup_status.get("cadence"),
            "next_run": backup_status.get("next_run")
            if backup_status.get("enabled") else None,
            "scheduled_count": int(
                backup_status.get("scheduled_count") or 0),
            "last_backup_age_hours": last_backup_age_hours,
            "last_backup_size_bytes": last_backup.get("size_bytes"),
            "recent_failures": len(
                backup_status.get("recent_failures") or []),
        },
        "aggregates_only": True,
    }
    report["text_hi"] = render_report_hi(report)
    return report


def _human_bytes(n) -> str:
    try:
        n = float(n)
    except (TypeError, ValueError):
        return "?"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def render_report_hi(report: dict) -> str:
    """Devanagari summary. Counts only -- this text is what lands in
    the dashboard and the local outbox, so it carries no PII either."""
    cadence_hi = "रोज़ की" if report["cadence"] == "daily" \
        else "हफ़्ते की"
    period_hi = "पिछले 24 घंटे" if report["cadence"] == "daily" \
        else "पिछले 7 दिन"
    lines = [
        f"GharBase — {cadence_hi} रिपोर्ट",
        f"समय: {period_hi} (बनी: {report['generated_at']})",
        "",
        f"तालिकाएँ: {report['totals']['tables']} · कुल rows: "
        f"{report['totals']['rows']} · नए rows: "
        f"{report['totals']['new_rows']} · बदले rows: "
        f"{report['totals']['updated_rows']}",
    ]
    for table in report["tables"]:
        lines.append(
            f"- {table['name']}: कुल {table['total_rows']}, "
            f"नए {table['new_rows']}, बदले {table['updated_rows']}")
    if report["tables_skipped"]:
        lines.append(
            f"({report['tables_skipped']} तालिका रिपोर्ट में नहीं आई — "
            "नाम/ढांचा जाँच में नहीं उतरा।)")
    users, files, jobs = report["users"], report["files"], report["jobs"]
    lines += [
        "",
        f"Users: कुल {users['total']} (चालू {users['active']}, "
        f"admin {users['admins']}, नए {users['new_in_period']})",
        f"फ़ाइलें: कुल {files['total']} "
        f"({_human_bytes(files['total_bytes'])}), "
        f"नई {files['new_in_period']}",
        f"Jobs: लाइन में {jobs['queued']}, चल रहे {jobs['running']}, "
        f"पूरे {jobs['done']}, हार गए {jobs['dead']}",
    ]
    backup = report["backup"]
    if backup["last_backup_age_hours"] is None:
        backup_line = "Backup: अभी कोई scheduled backup नहीं बना है।"
    else:
        backup_line = (
            f"Backup: आख़िरी scheduled backup "
            f"{backup['last_backup_age_hours']} घंटे पहले बना "
            f"({_human_bytes(backup['last_backup_size_bytes'])}), "
            f"रखे हुए {backup['scheduled_count']}।")
    lines.append(backup_line)
    lines.append(
        "Backup schedule: " + ("चालू" if backup["schedule_enabled"]
                               else "बंद")
        + (f", अगला {backup['next_run']}" if backup["next_run"] else "")
        + f"। हाल की backup गलतियाँ: {backup['recent_failures']}।")
    if backup["recent_failures"]:
        lines.append("चेतावनी: backup में गलती हुई है — dashboard के "
                     "Backup पेज पर वजह देखो।")
    lines += [
        "",
        "ये रिपोर्ट सिर्फ़ गिनती है — इसमें किसी row का data, email "
        "या फ़ाइल का नाम नहीं है।",
    ]
    return "\n".join(lines) + "\n"


def write_report(reports_dir: Path, report: dict, *,
                 retention: int) -> dict:
    """Write .json + .txt (0600), prune oldest beyond retention.
    Only own-pattern regular files are ever pruned."""
    reports_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(reports_dir, 0o700)
    except OSError:
        pass
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    base = f"gharbase-report-{report['cadence']}-{stamp}"
    written = []
    for suffix, content in (
            (".json", json.dumps(report, ensure_ascii=False, indent=1)),
            (".txt", report["text_hi"])):
        path = reports_dir / (base + suffix)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        written.append(path.name)
    pruned = prune_reports(reports_dir, retention, keep_base=base)
    return {"filename": base + ".json", "text_filename": base + ".txt",
            "written": written, "pruned": pruned}


def prune_reports(reports_dir: Path, retention: int, *,
                  keep_base: str | None = None) -> list[str]:
    """Keep the newest ``retention`` reports (json+txt pairs)."""
    if not reports_dir.is_dir():
        return []
    bases: dict[str, float] = {}
    for path in reports_dir.iterdir():
        if REPORT_NAME_RE.match(path.name) and path.is_file() \
                and not path.is_symlink():
            base = path.name.rsplit(".", 1)[0]
            bases[base] = max(bases.get(base, 0.0),
                              path.stat().st_mtime)
    ordered = sorted(bases, key=lambda b: (bases[b], b))
    if keep_base in ordered:  # clock skew never deletes the just-made
        ordered.sort(key=lambda b: b == keep_base)
    excess = ordered[:-retention] if len(ordered) > retention else []
    pruned = []
    for base in excess:
        for suffix in (".json", ".txt"):
            path = reports_dir / (base + suffix)
            try:
                path.unlink()
                pruned.append(path.name)
            except OSError:
                pass
    return pruned


def list_reports(reports_dir: Path, *, limit: int = 20) -> list[dict]:
    if not reports_dir.is_dir():
        return []
    out = []
    for path in reports_dir.iterdir():
        if path.name.endswith(".json") and REPORT_NAME_RE.match(path.name) \
                and path.is_file() and not path.is_symlink():
            stat = path.stat()
            out.append({
                "filename": path.name,
                "cadence": path.name.split("-")[2],
                "size_bytes": stat.st_size,
                "created_at": datetime.fromtimestamp(
                    stat.st_mtime, timezone.utc).isoformat(),
                "_mtime": stat.st_mtime,
            })
    out.sort(key=lambda r: (r["_mtime"], r["filename"]), reverse=True)
    for row in out:
        del row["_mtime"]
    return out[:limit]


def read_report(reports_dir: Path, filename: str) -> dict | None:
    """Jailed read: strict own-pattern name, resolved parent must be
    the reports dir itself. Returns the stored report dict."""
    if not isinstance(filename, str) \
            or not REPORT_NAME_RE.match(filename) \
            or not filename.endswith(".json"):
        return None
    path = reports_dir / filename
    try:
        if path.resolve().parent != reports_dir.resolve() \
                or not path.is_file() or path.is_symlink():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def outbox_message(*, sender: str, to: str, report: dict) -> EmailMessage:
    """Local-outbox copy. Caller writes it with OutboxTransport --
    never SMTP -- so a report cannot leave the machine by itself."""
    cadence_hi = "रोज़ की" if report["cadence"] == "daily" \
        else "हफ़्ते की"
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = to
    msg["Subject"] = f"GharBase — {cadence_hi} रिपोर्ट (सिर्फ़ गिनती)"
    msg.set_content(report["text_hi"])
    return msg
