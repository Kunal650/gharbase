"""Generate DECISIONS.md from decisions.jsonl. Never hand-edit the output.

``public/decisions.jsonl`` is the single source of truth for the decision
log (one JSON object per line, append-only). ``public/DECISIONS.md`` is its
human view, rendered by this tool — the same pattern as
``build_public.py`` for the ledger/board, so the pair can never drift by
hand again (launch-gate item, closed at Task 55; before that the pair was
hand-synced and the .md had quietly grown richer than the .jsonl).

Validation before anything is rendered:
- every line is a JSON object with exactly the known fields;
- ``decision_id`` values are D-0001, D-0002, … in order, no gaps/dupes
  (append-only: reversing a decision is a new entry, old ones stay);
- ``date_ist`` is a real YYYY-MM-DD date and never goes backwards;
- title/decision/reason are non-empty, alternatives a non-empty list,
  ``reverses`` null or a non-empty string, ``task_refs`` task ids 1-10000,
  ``boss`` is "Muse" (workers never log boss decisions);
- every text field passes the secret/PII scanner with exemptions
  disabled, so an entry can never exempt itself (audit H3 rule).

Usage:
    python3 decisions.py --decisions public/decisions.jsonl --out public/DECISIONS.md
    python3 decisions.py --decisions public/decisions.jsonl --verify
    python3 decisions.py --decisions public/decisions.jsonl --out public/DECISIONS.md --check

Exit codes: 0 ok · 1 validation/scan/check failure (nothing written) ·
2 usage/IO. Stdlib only.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
import tempfile
from datetime import date

import chain
import scanner as scanner_mod

FIELDS = ("decision_id", "date_ist", "title", "decision", "reason",
          "alternatives_considered", "reverses", "task_refs", "boss")
# Hash chain (audit2 M8): every entry also carries prev_hash/hash over
# its canonical form, exactly like ledger/books. Migration: the shipped
# 9 entries predated chaining and were sealed in place once by
# `--migrate` (content preserved, chain fields added in order); from
# then on validate() requires the chain and appends go through
# append_decision(). Editing/deleting/reordering breaks verification;
# tail truncation is caught only against HEAD-ANCHORS.json in git
# history (audit2 M10 honesty rule).
CHAIN_FIELDS = ("prev_hash", "hash")
_ID_RE = re.compile(r"^D-(\d{4})$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

GENERATED_NOTE = ("Generated from `decisions.jsonl` by `tools/decisions.py` — "
                  "do not hand-edit. Append a new entry to the JSONL and "
                  "regenerate; reversing a decision is a new entry, never "
                  "an edit to an old one.")


class DecisionError(ValueError):
    """Validation failure; message is safe to print (no secret values)."""


def _short(value) -> str:
    """Bounded encodable echo (fuzz round 29: a 100k decision_id /
    date / extra field name made the refusal itself 100k chars)."""
    try:
        text = repr(value)
    except Exception:
        text = "<unprintable>"
    return text.encode("utf-8", "replace").decode("utf-8")[:80]


def load_decisions(path: str) -> list[dict]:
    entries: list[dict] = []
    # Fuzz round 6: invalid UTF-8 raised raw UnicodeDecodeError
    # past main()'s DecisionError handler (traceback, exit != 1).
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.readlines()
    except UnicodeDecodeError:
        raise DecisionError(
            f"{path}: not valid UTF-8 text") from None
    except (TypeError, ValueError) as exc:
        raise DecisionError(f"decisions path invalid: {exc}") from None
    if True:
        for lineno, line in enumerate(lines, 1):
            line = line.strip()
            if not line:
                continue
            try:
                entry = chain.strict_loads(line)
            except ValueError as exc:
                raise DecisionError(
                    f"{path}:{lineno}: invalid JSON ({exc})") from None
            if not isinstance(entry, dict):
                raise DecisionError(f"{path}:{lineno}: entry is not an object")
            entries.append(entry)
    return entries


def validate(entries: list[dict]) -> None:
    # Fuzz round 6: absurd in-memory shapes (None/dict/str entries)
    # must refuse typed, not Attribute/TypeError.
    if not isinstance(entries, list) or not entries:
        raise DecisionError("decisions file is empty")
    prev_date = None
    prev_hash = chain.GENESIS_HASH
    for i, e in enumerate(entries, 1):
        where = f"entry {i}"
        if not isinstance(e, dict):
            raise DecisionError(f"{where}: entry is not an object")
        if set(e) != set(FIELDS) | set(CHAIN_FIELDS):
            if set(e) == set(FIELDS):
                raise DecisionError(
                    f"{where}: unchained legacy entry — run "
                    "`decisions.py --migrate` once to seal the chain "
                    "(audit2 M8), then appends stay chained")
            raise DecisionError(
                f"{where}: fields must be exactly "
                f"{sorted(set(FIELDS) | set(CHAIN_FIELDS))}, "
                f"got {_short(sorted(str(k) for k in e))}")
        if e["prev_hash"] != prev_hash:
            raise DecisionError(
                f"{where}: prev_hash mismatch — an earlier decision "
                "was edited or removed")
        try:
            expected_hash = chain.entry_hash(e)
        except (TypeError, ValueError):
            raise DecisionError(
                f"{where}: entry is not hashable JSON") from None
        if e["hash"] != expected_hash:
            raise DecisionError(
                f"{where}: hash mismatch — this decision was edited "
                "after it was appended")
        prev_hash = e["hash"]
        if not isinstance(e["decision_id"], str):
            raise DecisionError(f"{where}: decision_id must be text")
        m = _ID_RE.match(e["decision_id"])
        if not m or int(m.group(1)) != i:
            raise DecisionError(
                f"{where}: decision_id must be D-{i:04d} "
                f"(sequential, append-only), got {_short(e['decision_id'])}")
        if not isinstance(e["date_ist"], str) or \
                not _DATE_RE.match(e["date_ist"]):
            raise DecisionError(
                f"{where}: date_ist must be YYYY-MM-DD exactly, "
                f"got {_short(e['date_ist'])}")
        try:
            d = date.fromisoformat(e["date_ist"])
        except ValueError:
            raise DecisionError(
                f"{where}: date_ist is not YYYY-MM-DD: {_short(e['date_ist'])}"
            ) from None
        if prev_date is not None and d < prev_date:
            raise DecisionError(f"{where}: date_ist goes backwards")
        prev_date = d
        for field in ("title", "decision", "reason"):
            if not isinstance(e[field], str) or not e[field].strip() \
                    or len(e[field]) > 8192:
                # Fuzz round 29: a 100k title rendered unbounded
                # into DECISIONS.md; legit entries are <600 chars.
                raise DecisionError(
                    f"{where}: {field} must be non-empty text "
                    "of at most 8192 chars")
        alts = e["alternatives_considered"]
        if (not isinstance(alts, list) or not alts or len(alts) > 50
                or not all(isinstance(a, str) and a.strip()
                           and len(a) <= 8192 for a in alts)):
            raise DecisionError(
                f"{where}: alternatives_considered must be a non-empty "
                "list of non-empty strings")
        if e["reverses"] is not None and not (
                isinstance(e["reverses"], str) and e["reverses"].strip()
                and len(e["reverses"]) <= 8192):
            raise DecisionError(
                f"{where}: reverses must be null or non-empty text")
        refs = e["task_refs"]
        if (not isinstance(refs, list) or len(refs) > 1000
                or not all(isinstance(t, int)
                           and not isinstance(t, bool)
                           and 1 <= t <= 10000 for t in refs)):
            raise DecisionError(
                f"{where}: task_refs must be task ids in 1..10000")
        if not isinstance(e["boss"], str) or e["boss"] != "Muse":
            raise DecisionError(
                f"{where}: boss must be \"Muse\" (workers never log "
                "boss decisions)")
        # Secret/PII scan, exemptions disabled: entry text can never
        # exempt itself. Findings are redacted by the scanner.
        texts = [e["title"], e["decision"], e["reason"], *alts]
        if e["reverses"]:
            texts.append(e["reverses"])
        for text in texts:
            findings = scanner_mod.scan_text(text, allow_exemptions=False)
            if findings:
                raise DecisionError(
                    f"{where} ({e['decision_id']}): secret/PII scan "
                    f"blocked entry text: {findings[0]}")


def render(entries: list[dict]) -> str:
    validate(entries)  # fuzz round 6: never render absurd shapes raw
    lines = [
        "# Decision Log — 10,000 Agents, Ek Cloud (GharBase)",
        "",
        "Every boss decision a future reader would ask \"why?\" about, with "
        "reasons. Append-only: reversing a decision is a new entry; the old "
        "entry stays readable. Machine-readable source: "
        "`public/decisions.jsonl` (this file is its generated human view).",
        "",
        "Boss: Muse · Owner: Kunal650 (GitHub)",
        "",
        f"_{GENERATED_NOTE}_",
        "",
        "---",
        "",
    ]
    esc = chain.md_escape  # audit2 M9: entry text can never inject
    for e in entries:       # headings/links/images/mentions/HTML
        lines += [
            f"## {e['decision_id']} — {e['date_ist']} — {esc(e['title'])}",
            "",
            f"**Decision:** {esc(e['decision'])}",
            "",
            f"**Reason:** {esc(e['reason'])}",
            "",
            "**Alternatives considered:** "
            + " ".join(esc(a) for a in e["alternatives_considered"]),
            "",
            f"**Reverses:** {esc(e['reverses']) if e['reverses'] else 'none'}"
            " · **Task refs:** "
            + (", ".join(str(t) for t in e["task_refs"]) or "—"),
            "",
        ]
    return "\n".join(lines).rstrip() + "\n"


def seal_entries(entries: list[dict]) -> list[dict]:
    """Add prev_hash/hash in order (migration + append share this)."""
    if not isinstance(entries, list) \
            or not all(isinstance(e, dict) for e in entries):
        raise DecisionError("entries must be a list of objects")
    sealed, prev = [], chain.GENESIS_HASH
    for e in entries:
        entry = {k: v for k, v in e.items() if k not in CHAIN_FIELDS}
        entry["prev_hash"] = prev
        try:
            entry["hash"] = chain.entry_hash(entry)
        except (TypeError, ValueError):
            raise DecisionError(
                "entry is not hashable JSON") from None
        prev = entry["hash"]
        sealed.append(entry)
    return sealed


def migrate(path: str) -> int:
    """One-time sealing of a legacy unchained decisions file (M8).

    Content is preserved field-for-field; only chain fields are added.
    Refuses a partially chained file (that is tampering, not legacy)."""
    # Audit8 L11: never migrate through a symlinked decisions path
    # (the replace would swap the link itself, and the old
    # predictable path + ".tmp" write followed a planted symlink
    # over a victim file).
    if os.path.islink(path):
        raise DecisionError(
            "decisions path is a symlink — refusing to migrate; "
            "pass the real file path")
    with chain.file_lock(path):
        entries = load_decisions(path)
        chained = [set(CHAIN_FIELDS) <= set(e) for e in entries]
        if all(chained):
            validate(entries)
            return 0
        if any(chained):
            raise DecisionError(
                "partially chained decisions file — refusing to migrate; "
                "investigate before sealing anything")
        sealed = seal_entries(entries)
        validate(sealed)
        # Audit8 L11: unpredictable O_EXCL temp in the same
        # directory (mkstemp), fsync, replace -- a planted
        # decisions.jsonl.tmp symlink is never followed. The
        # original file mode is preserved.
        directory = os.path.dirname(os.path.abspath(path))
        mode = stat.S_IMODE(os.stat(path).st_mode)
        fd, tmp = tempfile.mkstemp(
            prefix=".decisions-", suffix=".tmp", dir=directory)
        try:
            os.fchmod(fd, mode)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                for e in sealed:
                    fh.write(chain.canonical(e) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return len(sealed)


def append_decision(path: str, fields: dict) -> dict:
    """Validate + chain + append one decision. The only write path."""
    if not isinstance(fields, dict):
        raise DecisionError("decision fields must be an object")
    reserved = set(CHAIN_FIELDS) & set(fields)
    if reserved:
        raise DecisionError(f"caller may not set {sorted(reserved)}")
    with chain.file_lock(path):
        entries = load_decisions(path) if os.path.exists(path) else []
        if entries:
            validate(entries)
        entry = dict(fields)
        entry["prev_hash"] = entries[-1]["hash"] if entries \
            else chain.GENESIS_HASH
        try:
            entry["hash"] = chain.entry_hash(entry)
        except (TypeError, ValueError):
            raise DecisionError(
                "decision fields are not hashable JSON") from None
        validate(entries + [entry])
        chain.append_line(path, entry)
        return entry


def generate(decisions_path: str) -> str:
    entries = load_decisions(decisions_path)
    validate(entries)
    return render(entries)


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
    parser.add_argument("--decisions", required=True,
                        help="path to decisions.jsonl")
    parser.add_argument("--out", help="path for generated DECISIONS.md")
    parser.add_argument("--verify", action="store_true",
                        help="validate + scan only, write nothing")
    parser.add_argument("--migrate", action="store_true",
                        help="one-time: seal a legacy unchained file")
    parser.add_argument("--check", action="store_true",
                        help="fail if --out differs from regenerated output")
    args = parser.parse_args(argv)
    if args.check and not args.out:
        parser.error("--check needs --out")
    if not (args.out or args.verify or args.migrate):
        parser.error("give --out, --verify and/or --migrate")
    if args.migrate:
        try:
            n = migrate(args.decisions)
        except (DecisionError, OSError) as exc:
            print(f"decisions: FAIL: {exc}", file=sys.stderr)
            return 1
        print(f"decisions: migrated {n} entries onto the hash chain"
              if n else "decisions: already chained, nothing to migrate")
        if not (args.out or args.verify):
            return 0
    try:
        entries = load_decisions(args.decisions)
        validate(entries)
        rendered = render(entries)
    except (DecisionError, OSError) as exc:
        print(f"decisions: FAIL: {exc}", file=sys.stderr)
        return 1
    if args.verify:
        print(f"decisions verify OK: {len(entries)} entries "
              f"({entries[0]['decision_id']}..{entries[-1]['decision_id']}, "
              f"head {entries[-1]['hash'][:12]}), hash chain intact, "
              "sequential, scanner clean")
    if args.check:
        try:
            with open(args.out, encoding="utf-8") as fh:
                on_disk = fh.read()
        except OSError as exc:
            print(f"decisions: FAIL: cannot read {args.out}: {exc}",
                  file=sys.stderr)
            return 1
        if on_disk != rendered:
            print(f"decisions: FAIL: {args.out} differs from regenerated "
                  "output (hand-edited? regenerate, never hand-edit)",
                  file=sys.stderr)
            return 1
        print(f"decisions check OK: {args.out} matches decisions.jsonl "
              f"exactly ({len(entries)} entries)")
    elif args.out:
        try:
            _write_generated(args.out, rendered)
        except OSError as exc:
            print(f"decisions: FAIL: {exc}", file=sys.stderr)
            return 1
        print(f"decisions: wrote {args.out} ({len(entries)} entries)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
