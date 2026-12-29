"""Generate LEDGER.md + BOARD.md from ledger.jsonl. Never hand-edit outputs.

Every number is folded from the append-only JSONL (see ledger.py); there is
no input anywhere for "tasks passed" as a typed number. Output is
deterministic (same ledger -> byte-identical files; `Updated` comes from
the latest entry date, not the wall clock), so `--check` can detect a
hand-edited generated file by regenerating in memory and diffing.

Usage:
    python3 build_public.py --ledger public/ledger.jsonl --out-dir public
    python3 build_public.py --ledger public/ledger.jsonl --verify
    python3 build_public.py --ledger public/ledger.jsonl --out-dir public --check

Exit codes: 0 ok · 1 validation/scan/check failure (nothing generated) · 2 usage/IO.
Users/revenue/cost are sourced from the hash-chained open-books file
(audit M10) — there is no flag or parameter for a typed number. The
books default to ``open-books.jsonl`` beside the ledger; generation
refuses to run without them rather than inventing zeros.
"""

from __future__ import annotations

import argparse
import os
import re
from datetime import date
import sys
import tempfile

import chain
import ledger as ledger_mod
import open_books


GENERATED_NOTE = ("Generated from `ledger.jsonl` + `open-books.jsonl` by "
                  "`build_public.py` — do not hand-edit. Corrections are "
                  "new ledger/books entries, never silent edits.")


def _esc(text: str | None) -> str:
    return chain.md_escape(text)  # audit M10: links/HTML/table-safe


def _pct(passed: int, total: int) -> str:
    # Fuzz round 7: absurd counts refuse typed, never nan/inf/overflow.
    if isinstance(passed, bool) or isinstance(total, bool) \
            or not isinstance(passed, int) or not isinstance(total, int) \
            or passed < 0 or total < 0 or passed > total \
            or total > 10 ** 9:
        raise chain.ChainError("invalid passed/total counts")
    pct = passed / total * 100 if total else 0.0
    return ("%.4f" % pct).rstrip("0").rstrip(".") + "%"


def _board_line(c: dict, totals: dict) -> str:
    # Fuzz round 28 (Task 472): absurd counts/totals leaked
    # TypeError/KeyError/ValueError from the format string.
    if not isinstance(c, dict) or not isinstance(totals, dict) \
            or any(isinstance(v, bool) or not isinstance(v, int)
                   for v in (c.get("passed"), c.get("total"),
                             totals.get("users"),
                             totals.get("revenue_paise"),
                             totals.get("cost_paise"))) \
            or not (0 <= totals["users"] <= 10 ** 9):
        raise chain.ChainError("board line inputs malformed")
    return (f"**{c['passed']:,} / {c['total']:,} tasks passed "
            f"({_pct(c['passed'], c['total'])}) · {totals['users']} users · "
            f"Revenue {open_books.format_inr(totals['revenue_paise'])} · "
            f"Cost {open_books.format_inr(totals['cost_paise'])}**")


def _updated(entries: list[dict]) -> str:
    # Fuzz round 18 (Task 432): absurd entries crashed raw, and
    # int/surrogate/impossible dates rendered as the board date.
    if not isinstance(entries, list) or any(
            not isinstance(e, dict) for e in entries):
        raise chain.ChainError("render inputs malformed")
    dates = []
    for entry in entries:
        value = entry.get("date_ist")
        if value is None:
            continue
        if not isinstance(value, str) \
                or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            raise chain.ChainError("render inputs malformed")
        try:
            date.fromisoformat(value)
        except ValueError:
            raise chain.ChainError(
                "render inputs malformed") from None
        dates.append(value)
    return max(dates, default="—")


def _check_render_inputs(entries, tasks, totals) -> None:
    if not isinstance(entries, list) \
            or any(not isinstance(e, dict) for e in entries) \
            or not isinstance(tasks, dict) \
            or not isinstance(totals, dict) \
            or not {"users", "revenue_paise", "cost_paise",
                    "net_paise", "entries"} <= set(totals):
        raise chain.ChainError("render inputs malformed")
    # Fuzz round 18 (Task 432): absurd task keys/values and
    # non-integer/negative totals rendered nonsense board numbers.
    if any(isinstance(k, bool) or not isinstance(k, int)
           or not (1 <= k <= 10000)
           or not isinstance(v, ledger_mod.TaskState)
           for k, v in tasks.items()):
        raise chain.ChainError("render inputs malformed")
    for field in ("users", "revenue_paise", "cost_paise", "entries"):
        value = totals[field]
        if isinstance(value, bool) or not isinstance(value, int) \
                or not (0 <= value <= 10 ** 15):
            raise chain.ChainError("render inputs malformed")
    net = totals["net_paise"]
    if isinstance(net, bool) or not isinstance(net, int) \
            or not (-(10 ** 15) <= net <= 10 ** 15):
        raise chain.ChainError("render inputs malformed")
    head = totals.get("head")
    if head is not None and (not isinstance(head, str)
                             or len(head) > 64
                             or any(0xD800 <= ord(c) <= 0xDFFF
                                    for c in head)):
        raise chain.ChainError("render inputs malformed")
    _updated(entries)  # date shapes refuse here, not mid-render


def render_board(entries: list[dict], tasks: dict, totals: dict) -> str:
    _check_render_inputs(entries, tasks, totals)
    c = ledger_mod.counts(tasks)
    rate = c["first_attempt_pass_rate"]
    rate_str = "— (no verdicts yet)" if rate is None else f"{rate * 100:.1f}%"
    lines = [
        "# Honest Board — 10,000 Agents, Ek Cloud (GharBase)",
        "",
        _board_line(c, totals),
        "",
        f"Running now: {c['running']} · Rework: {c['rework']} · "
        f"Rejected: {c['rejected']} · Blocked: {c['blocked']}",
        f"First-attempt pass rate: {rate_str}",
        (f"Money: revenue {open_books.format_inr(totals['revenue_paise'])} · "
         f"cost {open_books.format_inr(totals['cost_paise'])} · net "
         f"{open_books.format_inr(totals['net_paise'])} · "
         f"users {totals['users']} "
         "(all derived from `open-books.jsonl`, never typed)"),
        f"Updated: {_updated(entries)} (IST) · Sources: `ledger.jsonl` "
        f"({len(entries)} entries, head "
        f"`{str(entries[-1].get('hash') or 'none')[:12] if entries else 'none'}`)"
        f" + `open-books.jsonl` ({totals['entries']} entries, head "
        f"`{totals.get('head', 'none')}`)",
        "",
        "10,000 = total specialist agent-tasks in a public ledger, run in "
        "waves under Muse as boss — not 10,000 agents at once. A task "
        "counts only after boss verification (PASS). REWORK, REJECT and "
        "BLOCKED stay visible; corrections are new entries and can move "
        "the count down. Zeros are shown as zeros. No income is promised.",
        "",
        "## Category progress",
        "",
        "| Category | Passed | Budget |",
        "|---|---:|---:|",
    ]
    for category, budget in ledger_mod.CATEGORY_BUDGETS.items():
        lines.append(f"| {_esc(category)} | {c['category_passed'][category]} "
                     f"| {budget:,} |")
    if c["uncategorised_passed"]:
        lines.append(f"| Uncategorised (pre-tooling seed entries) | "
                     f"{c['uncategorised_passed']} | — |")
    lines += ["", f"_{GENERATED_NOTE}_", ""]
    return "\n".join(lines)


def render_ledger(entries: list[dict], tasks: dict, totals: dict) -> str:
    _check_render_inputs(entries, tasks, totals)
    c = ledger_mod.counts(tasks)
    lines = [
        "# Public Ledger — 10,000 Agents, Ek Cloud (GharBase)",
        "",
        f"Honest board: {_board_line(c, totals)}",
        f"Updated: {_updated(entries)} (IST)",
        "",
        "Rules: a task counts only after boss verification. REWORK, REJECT "
        "and BLOCKED stay visible. Corrections are new entries, never "
        "silent edits — and a correction can move the count down.",
        "",
        "| Task | Role | Brief | Artifact | Boss verdict | Date |",
        "|---:|---|---|---|---|---|",
    ]
    for task_id in sorted(tasks):
        t = tasks[task_id]
        verdict = t.state
        if t.corrected_by:
            verdict += " †"
        lines.append(
            f"| {task_id} | {_esc(t.role)} | {_esc(t.brief)} | "
            f"{_esc(t.artifact)} | {verdict} | {t.last_date or '—'} |")
    if not tasks:
        lines.append("| — | — | No tasks yet | — | — | — |")

    history_tasks = [tasks[i] for i in sorted(tasks)
                     if len(tasks[i].history) > 1 or tasks[i].corrected_by]
    if history_tasks:
        by_id = {e["entry_id"]: e for e in entries}
        lines += ["", "## Entry history (tasks with more than one entry)", ""]
        for t in history_tasks:
            lines.append(f"### Task {t.task_id} — standing state: {t.state}")
            lines.append("")
            for entry_id in t.history:
                e = by_id[entry_id]
                detail = e["event"]
                if e["event"] == "CORRECTION":
                    detail += f" of {e['corrects']}"
                    if e.get("revised_verdict"):
                        detail += f" → verdict revised to {e['revised_verdict']}"
                if e.get("reason"):
                    detail += f" — {e['reason']}"
                lines.append(f"- `{entry_id}` {e['date_ist']} · attempt "
                             f"{e['attempt']} · {_esc(detail)}")
            lines.append("")
        lines.append("† corrected — see entry history above; the original "
                     "entries remain in `ledger.jsonl` unchanged.")
        lines.append("")
    lines += ["", f"_{GENERATED_NOTE}_",
              f"Sources: `ledger.jsonl` ({len(entries)} entries, head "
              f"`{str(entries[-1].get('hash') or 'none')[:12] if entries else 'none'}`) + "
              f"`open-books.jsonl` ({totals['entries']} entries, head "
              f"`{totals.get('head', 'none')}`)", ""]
    return "\n".join(lines)


def default_books_path(ledger_path: str) -> str:
    # Fuzz round 27 (Task 468): absurd ledger paths leaked raw
    # TypeError, and surrogate/overlong paths rendered nonsense.
    from pathlib import Path as _Path
    if not isinstance(ledger_path, (str, _Path)) \
            or not str(ledger_path) or len(str(ledger_path)) > 4096:
        raise chain.ChainError("ledger path malformed")
    try:
        str(ledger_path).encode("utf-8")
    except UnicodeEncodeError:
        raise chain.ChainError("ledger path malformed") from None
    return os.path.join(os.path.dirname(os.path.abspath(ledger_path)),
                        "open-books.jsonl")


def generate(ledger_path: str,
             open_books_path: str | None = None) -> dict[str, str]:
    """Validate ledger + open books, then render both files in memory.

    Audit M10: users/revenue/cost come only from the hash-chained
    open-books file (default: beside the ledger). Missing/tampered
    books raise and generate nothing — zeros are never invented.
    (v4 merge: Task 54's stricter API supersedes Task 43's typed-arg
    refusal; there is no typed parameter left to refuse.)
    """
    books_path = open_books_path or default_books_path(ledger_path)
    if not os.path.exists(books_path):
        raise ledger_mod.LedgerError(
            f"open-books file not found: {books_path} — board numbers "
            "are sourced from open books, never typed or defaulted")
    entries = ledger_mod.read_entries(ledger_path)
    tasks = ledger_mod.validate_ledger(entries)  # chain + scanner + semantics
    book_entries, totals = open_books.read_and_validate(books_path)
    totals["head"] = book_entries[-1]["hash"][:12] if book_entries else "none"
    return {
        "LEDGER.md": render_ledger(entries, tasks, totals),
        "BOARD.md": render_board(entries, tasks, totals),
    }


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
    parser.add_argument("--out-dir", help="directory for LEDGER.md/BOARD.md")
    parser.add_argument("--verify", action="store_true",
                        help="verify chain + scan + semantics only, write nothing")
    parser.add_argument("--check", action="store_true",
                        help="fail if files in --out-dir differ from generated "
                             "output (hand-edit detector)")
    parser.add_argument("--open-books",
                        help="path to open-books.jsonl (default: beside "
                             "the ledger); users/revenue/cost are "
                             "sourced from it, never typed")
    args = parser.parse_args(argv)

    if not args.verify and not args.out_dir:
        parser.error("--out-dir is required unless --verify")
    try:
        if args.verify and not args.open_books and not os.path.exists(
                default_books_path(args.ledger)):
            outputs = {}  # ledger-only verify; nothing generated
        else:
            outputs = generate(args.ledger, args.open_books)
        entries = ledger_mod.read_entries(args.ledger)
        c = ledger_mod.counts(ledger_mod.fold(entries))
    except (ledger_mod.LedgerError, chain.ChainError, OSError) as exc:
        print(f"build_public: FAILED — {exc}", file=sys.stderr)
        print("build_public: nothing generated.", file=sys.stderr)
        return 1

    if args.verify:
        print(f"verify OK: {len(entries)} entries, hash chain intact, "
              f"scanner clean, {c['passed']}/{c['total']} passed")
        return 0
    if args.check:
        stale = []
        for name, content in outputs.items():
            path = os.path.join(args.out_dir, name)
            try:
                with open(path, encoding="utf-8") as fh:
                    if fh.read() != content:
                        stale.append(name)
            except OSError:
                stale.append(name)
        if stale:
            print(f"check FAILED: {', '.join(stale)} differ(s) from generated "
                  "output — hand-edited or stale. Regenerate, never hand-edit.",
                  file=sys.stderr)
            return 1
        print("check OK: generated files match ledger.jsonl exactly")
        return 0

    try:
        os.makedirs(args.out_dir, exist_ok=True)
        for name in outputs:
            path = os.path.join(args.out_dir, name)
            if os.path.islink(path):
                raise OSError(
                    f"output path is a symlink -- refusing to "
                    f"write through it: {path}")
        for name, content in outputs.items():
            _write_generated(os.path.join(args.out_dir, name),
                             content)
    except OSError as exc:
        print(f"build_public: FAILED -- {exc}", file=sys.stderr)
        print("build_public: nothing generated.", file=sys.stderr)
        return 1
    print(f"generated LEDGER.md + BOARD.md in {args.out_dir} "
          f"({c['passed']}/{c['total']} passed, {len(entries)} entries)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
