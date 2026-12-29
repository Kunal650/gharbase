"""Generate every public transparency file from the two JSONL sources.

Canonical generator (Task 48, merged in-repo at Task 49). Renders:
- BOARD.md + LEDGER.md   build_public.generate (Task 9/43; users/revenue/
                         cost derived from open-books, typed values refused)
- OPEN-BOOKS.md          open_books.render_open_books (Task 32)
- DECISIONS.md           decisions.render (Task 55; hash-chained, M8)
- HEAD-ANCHORS.json      chain.render_anchors (audit2 M10)
- reports/<ISO>.md       weekly_report.generate_report (Task 32)

Both JSONL inputs are hash-chain- and scanner-validated before anything
renders; tampered input generates nothing. Output is deterministic, so
--check detects hand-edited files. No number in any output is hand-typed.

Usage:
    python3 tools/generate_public.py [--public-dir public]
                                     [--week-start 2026-12-21]
    python3 tools/generate_public.py --check
    python3 tools/generate_public.py --verify
Exit codes: 0 ok · 1 validation/check failure · 2 usage/IO.
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
from datetime import date

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import board as board_mod            # Task 32 (board_line for the summary)
import decisions as decisions_mod    # Task 55/78 (DECISIONS.md + chain)
import build_public                  # Task 9/43 BOARD + LEDGER renderer
import chain                         # Task 32
import ledger as ledger_mod          # Task 9
import open_books                    # Task 32
import weekly_report                 # Task 32

DEFAULT_WEEK_START = "2026-12-21"  # Monday of 2026-W52, project start week


def report_relpath(week_start: date) -> str:
    # Fuzz round 27 (Task 468): an absurd week_start crashed raw
    # AttributeError instead of the chain refusal.
    if not isinstance(week_start, date):
        raise chain.ChainError("week_start must be a date")
    iso = week_start.isocalendar()
    return os.path.join("reports", f"{iso.year}-W{iso.week:02d}.md")


def generate_outputs(public_dir: str, week_start: date) -> dict[str, str]:
    """Validate both chains, then render every public file in memory."""
    ledger_path = os.path.join(public_dir, "ledger.jsonl")
    books_path = os.path.join(public_dir, "open-books.jsonl")
    ledger_entries = ledger_mod.read_entries(ledger_path)
    ledger_mod.validate_ledger(ledger_entries)   # chain+scan+fold
    book_entries = chain.read_entries(books_path)
    open_books.validate_books(book_entries)      # chain+scan+fold
    outputs = build_public.generate(ledger_path,
                                    open_books_path=books_path)
    outputs["OPEN-BOOKS.md"] = open_books.render_open_books(book_entries)
    outputs[report_relpath(week_start)] = weekly_report.generate_report(
        ledger_entries, book_entries, week_start)
    # Audit2 M8/M10: DECISIONS.md is generated + chain-checked here too,
    # and HEAD-ANCHORS.json records every chain head. The anchor detects
    # tail truncation / whole-chain rewrite only against a previously
    # committed copy (git history) — see chain.ANCHOR_NOTE.
    chains = {"ledger": ledger_entries, "open-books": book_entries}
    decisions_path = os.path.join(public_dir, "decisions.jsonl")
    if os.path.exists(decisions_path):
        decision_entries = decisions_mod.load_decisions(decisions_path)
        decisions_mod.validate(decision_entries)
        outputs["DECISIONS.md"] = decisions_mod.render(decision_entries)
        chains["decisions"] = decision_entries
    outputs[chain.ANCHOR_FILENAME] = chain.render_anchors(chains)
    return outputs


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
    parser.add_argument("--public-dir",
                        default=os.path.join(HERE, "..", "public"))
    parser.add_argument("--week-start", default=DEFAULT_WEEK_START,
                        help="YYYY-MM-DD, first day of the report week")
    parser.add_argument("--check", action="store_true",
                        help="fail if generated files differ on disk")
    parser.add_argument("--verify", action="store_true",
                        help="verify both hash chains + scanners only")
    args = parser.parse_args(argv)
    try:
        week_start = date.fromisoformat(args.week_start)
    except ValueError:
        parser.error(f"--week-start must be YYYY-MM-DD, got "
                     f"{args.week_start!r}")
    try:
        outputs = generate_outputs(args.public_dir, week_start)
        ledger_entries = ledger_mod.read_entries(
            os.path.join(args.public_dir, "ledger.jsonl"))
        book_entries = chain.read_entries(
            os.path.join(args.public_dir, "open-books.jsonl"))
        board = board_mod.board_line(ledger_entries, book_entries)
    except Exception as exc:  # validation must generate nothing
        print(f"generate: FAILED — {exc}", file=sys.stderr)
        print("generate: nothing generated.", file=sys.stderr)
        return 1

    if args.verify:
        # Anchor check (M10): a shipped anchor that no longer matches
        # means truncation/rewrite, or appends without regeneration.
        anchor_path = os.path.join(args.public_dir, chain.ANCHOR_FILENAME)
        chains = {"ledger": ledger_entries, "open-books": book_entries}
        decisions_path = os.path.join(args.public_dir, "decisions.jsonl")
        if os.path.exists(decisions_path):
            chains["decisions"] = decisions_mod.load_decisions(
                decisions_path)
        if os.path.exists(anchor_path):
            with open(anchor_path, encoding="utf-8") as fh:
                chain.check_anchors(fh.read(), chains)
            anchor_note = "head anchors match"
        else:
            anchor_note = ("WARNING: no HEAD-ANCHORS.json — tail "
                           "truncation would be undetectable")
        print(f"verify OK: ledger {len(ledger_entries)} entries "
              f"(head {ledger_entries[-1]['hash'][:12]}), open-books "
              f"{len(book_entries)} entries "
              f"(head {book_entries[-1]['hash'][:12]}), hash chains "
              f"intact, scanners clean, {anchor_note} · {board}")
        return 0
    if args.check:
        stale = []
        for name, content in outputs.items():
            try:
                with open(os.path.join(args.public_dir, name),
                          encoding="utf-8") as fh:
                    if fh.read() != content:
                        stale.append(name)
            except OSError:
                stale.append(name)
        if stale:
            print(f"check FAILED: {', '.join(stale)} differ(s) from "
                  "generated output — hand-edited or stale. Regenerate, "
                  "never hand-edit.", file=sys.stderr)
            return 1
        print(f"check OK: {', '.join(outputs)} match ledger.jsonl + "
              f"open-books.jsonl exactly · {board}")
        return 0
    try:
        # Refuse before writing anything if any output is a link,
        # so a planted symlink cannot leave a half-generated tree.
        for name in outputs:
            path = os.path.join(args.public_dir, name)
            if os.path.islink(path):
                raise OSError(
                    f"output path is a symlink -- refusing to "
                    f"write through it: {path}")
        for name, content in outputs.items():
            _write_generated(os.path.join(args.public_dir, name),
                             content)
    except OSError as exc:
        print(f"generate: FAILED -- {exc}", file=sys.stderr)
        print("generate: nothing generated.", file=sys.stderr)
        return 1
    print(f"generated {', '.join(outputs)} in {args.public_dir} · {board}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
