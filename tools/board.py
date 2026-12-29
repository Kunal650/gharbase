"""Honest board integration — Task 32.

``render_board(ledger_entries, book_entries)`` is the whole API, and it
deliberately has NO users/revenue/cost parameters: those numbers come
from the open-books data (``open_books.totals``) or nowhere. There is no
code path by which a typed number reaches the board. Task counts come
from folding the hash-chained task ledger. Both inputs are chain- and
scanner-validated before rendering; tampered input generates nothing.

This supersedes the Wave 2 Task 9 ``build_public.py`` board, whose
``--users/--revenue-inr/--cost-inr`` flags were typed numbers (its own
docstring said they "must be sourced from open-books tooling, never
typed from memory" once that tooling landed — this is that tooling).

Usage:
    python3 board.py --ledger public/ledger.jsonl \
        --open-books public/open-books.jsonl --out public/BOARD.md
    python3 board.py --ledger ... --open-books ... --check public/BOARD.md
Exit codes: 0 ok · 1 validation/check failure (nothing written) · 2 usage/IO.
Stdlib only.
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile

import chain
import open_books
import task_ledger


def _esc(text) -> str:
    return chain.md_escape(text)  # audit M10


def _pct(passed: int, total: int) -> str:
    # Fuzz round 26 (Task 464): mirror build_public._pct (round
    # 7) -- absurd counts leaked TypeError or rendered nonsense
    # percentages (negative, >100%, huge) on the public board.
    if isinstance(passed, bool) or isinstance(total, bool) \
            or not isinstance(passed, int) or not isinstance(total, int) \
            or passed < 0 or total < 0 or passed > total \
            or total > 10 ** 9:
        raise chain.ChainError("invalid passed/total counts")
    pct = passed / total * 100 if total else 0.0
    return ("%.4f" % pct).rstrip("0").rstrip(".") + "%"


def board_line(ledger_entries: list[dict], book_entries: list[dict]) -> str:
    """One-line honest board, fully derived. Reused by weekly report."""
    tasks = task_ledger.validate_task_ledger(ledger_entries)
    c = task_ledger.counts(tasks)
    t = open_books.validate_books(book_entries)
    return (f"**{c['passed']:,} / {c['total']:,} tasks passed "
            f"({_pct(c['passed'], c['total'])}) · {t['users']} users · "
            f"Revenue {open_books.format_inr(t['revenue_paise'])} · "
            f"Cost {open_books.format_inr(t['cost_paise'])}**")


def render_board(ledger_entries: list[dict],
                 book_entries: list[dict]) -> str:
    """Render BOARD.md from data only. No typed-number parameters exist."""
    tasks = task_ledger.validate_task_ledger(ledger_entries)
    c = task_ledger.counts(tasks)
    t = open_books.validate_books(book_entries)
    rate = c["first_attempt_pass_rate"]
    rate_str = "— (no verdicts yet)" if rate is None else f"{rate * 100:.1f}%"
    updated = max(
        [str(e.get("date_ist") or e.get("date") or "")
         for e in ledger_entries]
        + [e["date"] for e in book_entries],
        default="—")
    ledger_head = ledger_entries[-1]["hash"][:12] if ledger_entries else "none"
    books_head = book_entries[-1]["hash"][:12]
    lines = [
        "# Honest Board — 10,000 Agents, Ek Cloud (GharBase)",
        "",
        board_line(ledger_entries, book_entries),
        "",
        f"Running now: {c['running']} · Rework: {c['rework']} · "
        f"Rejected: {c['rejected']} · Blocked: {c['blocked']}",
        f"First-attempt pass rate: {rate_str}",
        f"Money: revenue {open_books.format_inr(t['revenue_paise'])} · "
        f"cost {open_books.format_inr(t['cost_paise'])} · net "
        f"{open_books.format_inr(t['net_paise'])} · users {t['users']} "
        "(all derived from `open-books.jsonl`, never typed)",
        f"Updated: {updated} (IST) · Sources: `ledger.jsonl` "
        f"({len(ledger_entries)} entries, head `{ledger_head}`) + "
        f"`open-books.jsonl` ({len(book_entries)} entries, head "
        f"`{books_head}`)",
        "",
        "10,000 = total specialist agent-tasks in a public ledger, run in "
        "waves under Muse as boss — not 10,000 agents at once. A task "
        "counts only after boss verification (PASS). REWORK, REJECT and "
        "BLOCKED stay visible; corrections are new entries and can move "
        "the count down. Users are evidenced real external users only "
        "(one anonymised `User #N` open-books entry each); customers are "
        "not counted as users. Zeros are shown as zeros. No income is "
        "promised.",
        "",
        "## Category progress",
        "",
        "| Category | Passed | Budget |",
        "|---|---:|---:|",
    ]
    for category, budget in task_ledger.CATEGORY_BUDGETS.items():
        lines.append(f"| {_esc(category)} | {c['category_passed'][category]} "
                     f"| {budget:,} |")
    if c["uncategorised_passed"]:
        lines.append(f"| Uncategorised (pre-tooling seed entries) | "
                     f"{c['uncategorised_passed']} | — |")
    lines += [
        "",
        "_Generated from `ledger.jsonl` + `open-books.jsonl` by `board.py` "
        "— do not hand-edit. Every number above is folded from those two "
        "hash-chained files; there is no input for a typed number._",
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
    parser.add_argument("--ledger", required=True, help="path to ledger.jsonl")
    parser.add_argument("--open-books", required=True,
                        help="path to open-books.jsonl")
    parser.add_argument("--out", help="write BOARD.md here")
    parser.add_argument("--check", metavar="PATH",
                        help="fail if PATH differs from generated board "
                             "(hand-edit detector)")
    args = parser.parse_args(argv)
    if not args.out and not args.check:
        parser.error("--out or --check is required")
    try:
        ledger_entries = chain.read_entries(args.ledger)
        book_entries = chain.read_entries(args.open_books)
        rendered = render_board(ledger_entries, book_entries)
    except (chain.ChainError, OSError) as exc:
        print(f"board: FAILED — {exc}", file=sys.stderr)
        print("board: nothing generated.", file=sys.stderr)
        return 1
    if args.check:
        try:
            with open(args.check, encoding="utf-8") as fh:
                current = fh.read()
        except OSError:
            current = None
        if current != rendered:
            print(f"check FAILED: {args.check} differs from generated "
                  "board — hand-edited or stale. Regenerate, never "
                  "hand-edit.", file=sys.stderr)
            return 1
        print("check OK: board matches ledger.jsonl + open-books.jsonl")
        return 0
    try:
        _write_generated(args.out, rendered)
    except OSError as exc:
        print(f"board: FAILED -- {exc}", file=sys.stderr)
        print("board: nothing generated.", file=sys.stderr)
        return 1
    print(f"generated {args.out} from {args.ledger} + {args.open_books}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
