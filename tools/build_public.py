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
import sys

import chain
import ledger as ledger_mod
import open_books


GENERATED_NOTE = ("Generated from `ledger.jsonl` + `open-books.jsonl` by "
                  "`build_public.py` — do not hand-edit. Corrections are "
                  "new ledger/books entries, never silent edits.")


def _esc(text: str | None) -> str:
    return chain.md_escape(text)  # audit M10: links/HTML/table-safe


def _pct(passed: int, total: int) -> str:
    pct = passed / total * 100 if total else 0.0
    return ("%.4f" % pct).rstrip("0").rstrip(".") + "%"


def _board_line(c: dict, totals: dict) -> str:
    return (f"**{c['passed']:,} / {c['total']:,} tasks passed "
            f"({_pct(c['passed'], c['total'])}) · {totals['users']} users · "
            f"Revenue {open_books.format_inr(totals['revenue_paise'])} · "
            f"Cost {open_books.format_inr(totals['cost_paise'])}**")


def _updated(entries: list[dict]) -> str:
    return max((e["date_ist"] for e in entries), default="—")


def render_board(entries: list[dict], tasks: dict, totals: dict) -> str:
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
        f"`{entries[-1]['hash'][:12] if entries else 'none'}`)"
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
              f"`{entries[-1]['hash'][:12] if entries else 'none'}`) + "
              f"`open-books.jsonl` ({totals['entries']} entries, head "
              f"`{totals.get('head', 'none')}`)", ""]
    return "\n".join(lines)


def default_books_path(ledger_path: str) -> str:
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

    os.makedirs(args.out_dir, exist_ok=True)
    for name, content in outputs.items():
        with open(os.path.join(args.out_dir, name), "w", encoding="utf-8") as fh:
            fh.write(content)
    print(f"generated LEDGER.md + BOARD.md in {args.out_dir} "
          f"({c['passed']}/{c['total']} passed, {len(entries)} entries)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
