"""Weekly public report generator — Task 32.

Reads ``ledger.jsonl`` (task events) + ``open-books.jsonl`` (money/users)
and produces the weekly report markdown with ZERO hand-typed numbers:
every count, amount, list, and the next-wave section is folded from the
two hash-chained files. There is no boss-notes parameter — a note could
smuggle in a typed number, so context sentences are generated from the
data too (including honest zero-state sentences). Both inputs are
chain- and scanner-validated first; tampered input generates nothing.

Published weekly even if the week was all failures or nothing ran
(Task 4 §5): an empty week reports itself as empty.

Usage:
    python3 weekly_report.py --ledger public/ledger.jsonl \
        --open-books public/open-books.jsonl \
        --week-start 2026-12-21 --out public/reports/2026-W52.md
    # --out omitted: report goes to stdout
Exit codes: 0 ok · 1 validation failure (nothing generated) · 2 usage/IO.
Stdlib only.
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
from datetime import date, timedelta

import board as board_mod
import chain
import open_books
import task_ledger

FAILURE_EVENTS = ("REWORK", "REJECT", "BLOCKED")


def _esc(text) -> str:
    return chain.md_escape(text)  # audit M10


def _ledger_date(entry: dict) -> str:
    # Fuzz round 26 (Task 464): absurd entries leaked
    # AttributeError and a poisoned date value rendered verbatim
    # (surrogate/huge) into the generated report.
    if not isinstance(entry, dict):
        return ""
    value = entry.get("date_ist") or entry.get("date")
    if not isinstance(value, str) or len(value) > 64:
        return ""
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return ""
    return value


def _in_week(date_str: str, start: date, end: date) -> bool:
    # Fuzz round 26: non-text date / absurd bounds leaked
    # TypeError; anything unparseable is simply not in-week.
    if not isinstance(date_str, str) \
            or not isinstance(start, date) \
            or not isinstance(end, date):
        return False
    try:
        d = date.fromisoformat(date_str)
    except ValueError:
        return False
    return start <= d <= end


def _reason(entry: dict) -> str:
    # Fuzz round 26: absurd entries leaked AttributeError and a
    # non-text reason rendered as str() nonsense.
    if isinstance(entry, dict):
        value = entry.get("reason") or entry.get("verdict_reason")
        if isinstance(value, str) and value:
            try:
                value.encode("utf-8")
                return value
            except UnicodeEncodeError:
                pass
    return ("no reason recorded in ledger (defect — boss to correct "
            "with a new entry)")


def generate_report(ledger_entries: list[dict], book_entries: list[dict],
                    week_start: date) -> str:
    """Render one week's report. All numbers derived; see module docstring."""
    # Fuzz round 7: absurd shapes/week refuse typed (ChainError
    # family), never AttributeError/TypeError/OverflowError.
    if not isinstance(ledger_entries, list) \
            or not isinstance(book_entries, list):
        raise chain.ChainError("weekly report needs entry lists")
    if not isinstance(week_start, date) \
            or isinstance(week_start, bool):
        raise chain.ChainError("week_start must be a date")
    try:
        week_start + timedelta(days=6)
    except OverflowError:
        raise chain.ChainError("week_start too late to render a week") from None
    tasks = task_ledger.validate_task_ledger(ledger_entries)
    totals = open_books.validate_books(book_entries)
    c = task_ledger.counts(tasks)
    week_end = week_start + timedelta(days=6)
    iso = week_start.isocalendar()
    week_label = f"{iso.year}-W{iso.week:02d}"

    week_ledger = [e for e in ledger_entries
                   if _in_week(_ledger_date(e), week_start, week_end)]
    week_books = [e for e in book_entries
                  if _in_week(e["date"], week_start, week_end)]
    event_counts = {ev: sum(1 for e in week_ledger if e["event"] == ev)
                    for ev in sorted(task_ledger.EVENTS)}
    passed_week = [e for e in week_ledger if e["event"] == "PASS"]
    failures_week = [e for e in week_ledger if e["event"] in FAILURE_EVENTS]
    corrections_week = [e for e in week_ledger if e["event"] == "CORRECTION"] \
        + [e for e in week_books if e.get("corrects")]
    money_in = sum(e["amount_paise"] for e in week_books
                   if e["type"] == "revenue")
    money_out = sum(e["amount_paise"] for e in week_books
                    if e["type"] == "cost")
    new_users = sum(1 for e in week_books if e["type"] == "user")
    rate = c["first_attempt_pass_rate"]
    rate_str = "— (no verdicts yet)" if rate is None else f"{rate * 100:.1f}%"

    lines = [
        f"# Weekly Report — {week_label} "
        f"({week_start.isoformat()} to {week_end.isoformat()} IST)",
        "",
        "## Honest board",
        "",
        board_mod.board_line(ledger_entries, book_entries),
        "",
        f"Running now: {c['running']} · Rework (standing): {c['rework']} · "
        f"Rejected (standing): {c['rejected']} · Blocked (standing): "
        f"{c['blocked']} · First-attempt pass rate: {rate_str}",
        "",
        f"This week: +{event_counts['PASS']} PASS · "
        f"{event_counts['REWORK']} REWORK · {event_counts['REJECT']} "
        f"REJECT · {event_counts['BLOCKED']} BLOCKED · "
        f"{event_counts['ASSIGNED']} assigned · "
        f"{event_counts['DELIVERED']} delivered · "
        f"{event_counts['CORRECTION']} ledger corrections",
        "",
        "## What passed (boss-verified)",
        "",
    ]
    if passed_week:
        for e in passed_week:
            task = tasks[e["task_id"]]
            label = task.brief or task.role or "brief not in ledger"
            lines.append(
                f"- Task {e['task_id']} — {_esc(label)} "
                f"(wave {e.get('wave', '—')}, attempt "
                f"{e.get('attempt', '—')}, {_ledger_date(e)}). "
                f"Artifact: `{chain.md_code_escape(e.get('artifact') or task.artifact)}`.")
    elif c["passed"] == 0:
        lines.append("- Nothing has passed yet. Passed count is 0 — "
                     "shown as zero, not hidden.")
    else:
        lines.append("- No task passed this week.")
    lines += ["", "## What failed (kept visible)", ""]
    if failures_week:
        for e in failures_week:
            lines.append(
                f"- Task {e['task_id']} — {e['event']} "
                f"({_ledger_date(e)}, attempt {e.get('attempt', '—')}): "
                f"{_esc(_reason(e))}")
    else:
        lines.append("- No REWORK, REJECT, or BLOCKED verdicts this week. "
                     "Failures are listed here whenever they happen; an "
                     "empty list means none were recorded, and the ledger "
                     "is public so anyone can check.")
    lines += [
        "",
        "## Money (open books)",
        "",
        f"This week: in {open_books.format_inr(money_in)} · out "
        f"{open_books.format_inr(money_out)} · net "
        f"{open_books.format_inr(money_in - money_out)}",
        f"Cumulative: revenue {open_books.format_inr(totals['revenue_paise'])}"
        f" · cost {open_books.format_inr(totals['cost_paise'])} · net "
        f"{open_books.format_inr(totals['net_paise'])}",
        "",
    ]
    money_week = [e for e in week_books if e["type"] in ("revenue", "cost")]
    if money_week:
        for e in money_week:
            lines.append(
                f"- {e['entry_id']} · {e['date']} · {e['type']} "
                f"{open_books.format_inr(e['amount_paise'])} · "
                f"{_esc(e['category'])} · {_esc(e['counterparty'])} · {_esc(e['note'])}")
    elif totals["revenue_paise"] == 0 and totals["cost_paise"] == 0:
        lines.append("- No money moved this week, and none has moved yet: "
                     "revenue ₹0, cost ₹0. Zero is the complete answer; "
                     "no income is promised.")
    else:
        lines.append("- No money moved this week.")
    lines += [
        "",
        "## Users",
        "",
        f"Users: {totals['users']} cumulative · {new_users} new this week. "
        "A user is an evidenced real external person who installed and "
        "ran GharBase (one anonymised `User #N` open-books entry each). "
        "Downloads, stars, and page views are interest, not users, and "
        "are never counted here.",
        "",
        "## Corrections",
        "",
    ]
    if corrections_week:
        for e in corrections_week:
            if "event" in e:  # task-ledger correction
                lines.append(
                    f"- {e['entry_id']} corrected {e.get('corrects')} "
                    f"(task {e['task_id']}): {_esc(_reason(e))}")
            else:  # open-books correction
                lines.append(
                    f"- {e['entry_id']} corrected {e['corrects']} "
                    f"({e['type']} "
                    f"{open_books.format_inr(e['amount_paise'])}): "
                    f"{_esc(e['note'])}")
    else:
        lines.append("- None this week. Corrections are always new "
                     "entries; originals are never edited or deleted.")
    lines += ["", "## Next wave", ""]
    running = [tasks[i] for i in sorted(tasks) if tasks[i].state == "RUNNING"]
    rework = [tasks[i] for i in sorted(tasks) if tasks[i].state == "REWORK"]
    blocked = [tasks[i] for i in sorted(tasks) if tasks[i].state == "BLOCKED"]
    if running or rework or blocked:
        if running:
            lines.append(
                f"- In flight (wave {c['max_wave']}): "
                + ", ".join(f"task {t.task_id}" for t in running)
                + " — assigned in the ledger, awaiting boss verdict.")
        if rework:
            lines.append(
                "- Awaiting rework: "
                + ", ".join(f"task {t.task_id}" for t in rework)
                + " — same task IDs continue with attempt+1.")
        if blocked:
            lines.append(
                "- Blocked (visible, never faked past): "
                + ", ".join(f"task {t.task_id}" for t in blocked) + ".")
    elif c["tasks_seen"] == 0:
        lines.append("- No tasks are in the ledger yet. Next wave: not "
                     "assigned — this report invents no tasks and no "
                     "numbers.")
    else:
        lines.append(
            f"- Wave {c['max_wave']} has no tasks in flight. Wave "
            f"{c['max_wave'] + 1} is not assigned in the ledger yet — "
            "this report invents no tasks; assignments appear here once "
            "the boss records them.")
    ledger_head = ledger_entries[-1]["hash"][:12] if ledger_entries else "none"
    lines += [
        "",
        "---",
        "",
        f"_Generated by `weekly_report.py` from `ledger.jsonl` "
        f"({len(ledger_entries)} entries, head `{ledger_head}`) + "
        f"`open-books.jsonl` ({len(book_entries)} entries, head "
        f"`{book_entries[-1]['hash'][:12]}`). Zero hand-typed numbers: "
        "every count and amount above is folded from those two "
        "hash-chained files. Do not hand-edit._",
        "",
    ]
    return "\n".join(lines)


def _write_generated(path: str, content: str) -> None:
    """Audit10 platform L5: write a generated file without ever
    following a symlink. A symlinked output path refuses outright;
    the content lands in an unpredictable mkstemp file in the same
    directory (fsync, existing mode preserved) and os.replace swaps
    it in -- a planted ``<out>.tmp`` symlink is never followed, and
    a link swapped in after the check is replaced, not written
    through."""
    if os.path.islink(path):
        raise OSError(
            f"output path is a symlink -- refusing to write "
            f"through it: {path}")
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    try:
        mode = os.stat(path).st_mode & 0o777
    except OSError:
        mode = 0o644
    fd, tmp = tempfile.mkstemp(prefix=".generated-", suffix=".tmp",
                               dir=directory)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--ledger", required=True)
    parser.add_argument("--open-books", required=True)
    parser.add_argument("--week-start", required=True,
                        help="YYYY-MM-DD, first day of the report week")
    parser.add_argument("--out", help="write report here (default: stdout)")
    args = parser.parse_args(argv)
    try:
        week_start = date.fromisoformat(args.week_start)
    except ValueError:
        parser.error(f"--week-start must be YYYY-MM-DD, got "
                     f"{args.week_start!r}")
    try:
        ledger_entries = chain.read_entries(args.ledger)
        book_entries = chain.read_entries(args.open_books)
        report = generate_report(ledger_entries, book_entries, week_start)
    except (chain.ChainError, OSError) as exc:
        print(f"weekly_report: FAILED — {exc}", file=sys.stderr)
        print("weekly_report: nothing generated.", file=sys.stderr)
        return 1
    if args.out:
        try:
            _write_generated(args.out, report)
        except OSError as exc:
            print(f"weekly_report: FAILED -- {exc}", file=sys.stderr)
            print("weekly_report: nothing generated.", file=sys.stderr)
            return 1
        print(f"generated {args.out} from {args.ledger} + {args.open_books}")
    else:
        sys.stdout.write(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
