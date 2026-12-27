"""Hash-chain primitives shared by the task ledger and the open books.

Same scheme as Wave 2 Task 9 (``wave2/task09-ledger-tooling/ledger.py``):
every entry carries ``seq``, ``entry_id`` (``<prefix>-NNNNNN``),
``prev_hash`` (SHA-256 of the previous entry's canonical form) and ``hash``
(SHA-256 of its own canonical form, including ``prev_hash``). Editing,
deleting, inserting, or reordering any line breaks verification.

This proves internal consistency / tamper-evidence, not that the boss's
judgement was correct. Stdlib only.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os

GENESIS_HASH = "0" * 64


class ChainError(Exception):
    """Chain, format, or validation failure. Message says what broke."""


def canonical(entry: dict) -> str:
    """Deterministic JSON: sorted keys, no spaces, UTF-8 text kept as-is."""
    return json.dumps(entry, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)


def entry_hash(entry: dict) -> str:
    """SHA-256 of the entry's canonical form, excluding its own ``hash``."""
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()


def entry_id_for(prefix: str, seq: int) -> str:
    return f"{prefix}-{seq:06d}"



def strict_loads(line: str):
    """Audit2 Low 10: duplicate keys and non-standard numbers
    (NaN/Infinity) are corrupt, never last-wins/accepted."""
    def no_dupes(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"duplicate key {key!r}")
            obj[key] = value
        return obj
    def no_constant(name):
        raise ValueError(f"non-standard JSON number {name}")
    try:
        return json.loads(line, object_pairs_hook=no_dupes,
                          parse_constant=no_constant)
    except RecursionError:
        raise ValueError("JSON nested too deeply") from None

def read_entries(path: str) -> list[dict]:
    """Read a JSONL file. Missing file -> []. Blank/invalid lines fail."""
    if not os.path.exists(path):
        return []
    entries = []
    with open(path, encoding="utf-8") as fh:
        for line_no, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                raise ChainError(f"{path}:{line_no}: blank line in JSONL")
            try:
                obj = strict_loads(line)
            except ValueError as exc:
                raise ChainError(f"{path}:{line_no}: invalid JSON: {exc}") from exc
            if not isinstance(obj, dict):
                raise ChainError(f"{path}:{line_no}: line is not a JSON object")
            entries.append(obj)
    return entries


def verify_chain(entries: list[dict], prefix: str) -> None:
    """Raise ChainError if any entry was edited, deleted, or reordered."""
    prev_hash = GENESIS_HASH
    for i, entry in enumerate(entries, start=1):
        where = f"entry {i} ({entry.get('entry_id', '?')})"
        if type(entry.get("seq")) is not int or entry.get("seq") != i:
            raise ChainError(
                f"{where}: seq is {entry.get('seq')!r}, expected {i} "
                "(line deleted, inserted, or reordered?)")
        if entry.get("entry_id") != entry_id_for(prefix, i):
            raise ChainError(f"{where}: entry_id does not match seq {i}")
        if entry.get("prev_hash") != prev_hash:
            raise ChainError(
                f"{where}: prev_hash mismatch — an earlier entry was "
                "edited or removed")
        if entry.get("hash") != entry_hash(entry):
            raise ChainError(
                f"{where}: hash mismatch — this entry was edited after "
                "it was appended")
        prev_hash = entry["hash"]


def seal(entries: list[dict], prefix: str, fields: dict) -> dict:
    """Return ``fields`` plus seq/entry_id/prev_hash/hash for appending.

    Callers may not forge the reserved chain fields.
    """
    reserved = {"seq", "entry_id", "prev_hash", "hash"} & set(fields)
    if reserved:
        raise ChainError(f"caller may not set reserved fields {sorted(reserved)}")
    seq = len(entries) + 1
    entry = dict(fields)
    entry["seq"] = seq
    entry["entry_id"] = entry_id_for(prefix, seq)
    entry["prev_hash"] = entries[-1]["hash"] if entries else GENESIS_HASH
    entry["hash"] = entry_hash(entry)
    return entry


def append_line(path: str, entry: dict) -> None:
    """Append one canonical JSON line, fsynced.

    Audit9 M3: read_entries accepts a valid last line with no
    trailing newline (hand-edited / externally written file), but
    appending straight onto it merged two JSON objects into one
    line and corrupted the chain unreadably. If the existing file
    is non-empty and does not end with a newline, write the missing
    newline first so the new entry starts on its own line."""
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    prefix = ""
    try:
        if os.path.getsize(path) > 0:
            with open(path, "rb") as fh:
                fh.seek(-1, os.SEEK_END)
                if fh.read(1) != b"\n":
                    prefix = "\n"
    except FileNotFoundError:
        pass
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(prefix + canonical(entry) + "\n")
        fh.flush()
        os.fsync(fh.fileno())


@contextlib.contextmanager
def file_lock(path: str):
    """Exclusive advisory lock for read-verify-append (audit M10).

    Two concurrent appends must not fork the chain or duplicate seq:
    the whole read-verify-seal-append sequence runs under an flock on
    ``<path>.lock``. Blocking: a second writer waits, then re-reads
    the updated chain. The lock file itself is not part of the chain.
    """
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fh = open(path + ".lock", "a+")
    try:
        try:
            import fcntl
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        except ImportError:  # Windows fallback
            import msvcrt
            msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
        yield
    finally:
        fh.close()  # releases the lock


# Bidi/zero-width controls can visually spoof rendered text (audit2 M13).
_INVISIBLE = dict.fromkeys(
    [0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C,
     0x202D, 0x202E, 0x2060, 0x2066, 0x2067, 0x2068, 0x2069, 0xFEFF], None)


def md_escape(text) -> str:
    """Escape untrusted entry text for generated public Markdown
    (audit M10 + audit2 M9/M13): no link/image syntax, no raw HTML or
    entities, no autolinked URL, no @mention, no #ref, no emphasis or
    heading spoof, no table break, no bidi/zero-width spoofing.
    Backslash first so escapes cannot be pre-escaped away; & becomes
    &amp; so an entity like &#115; renders literally, never decoded."""
    out = str(text if text is not None else "—").translate(_INVISIBLE)
    out = out.replace("&", "&amp;")
    out = out.replace("\\", "\\\\")
    for ch in ("`", "[", "]", "<", ">", "|", "*", "_", "~", "#", "@",
               "!", "(", ")", ":"):
        out = out.replace(ch, "\\" + ch)
    return out.replace("\r\n", " ").replace("\n", " ").replace("\r", " ")


def md_code_escape(text) -> str:
    """Escape untrusted text placed inside a `code span` (audit2 M13):
    backslash escapes do NOT work inside code spans, so backticks and
    invisible controls are removed and newlines flattened instead."""
    out = str(text if text is not None else "—").translate(_INVISIBLE)
    return out.replace("`", "").replace("\r\n", " ") \
        .replace("\n", " ").replace("\r", " ")


# --------------------------------------------------------------------------
# Head anchors (audit2 M10): tail truncation / whole-chain rewrite
# --------------------------------------------------------------------------
# A hash chain alone proves only internal consistency: truncating the
# tail, or re-sealing a forged chain from genesis, still verifies.
# The anchor file records each chain's (entries, head) at generation
# time. It detects truncation/rewrite ONLY against a previously
# committed copy (git history): whoever can rewrite the JSONL can also
# regenerate the anchor. Say exactly that wherever this is claimed.

ANCHOR_FILENAME = "HEAD-ANCHORS.json"
ANCHOR_NOTE = ("Head anchors for the public hash chains. Regenerated by "
               "tools/generate_public.py; never hand-edit. An anchor "
               "detects tail truncation or whole-chain rewrite only "
               "when compared with a previously committed copy (git "
               "history) — it is not a signature and proves nothing "
               "about entries appended after the last commit.")


def head_anchor(entries: list[dict]) -> dict:
    return {"entries": len(entries),
            "head": entries[-1]["hash"] if entries else GENESIS_HASH}


def render_anchors(chains: dict[str, list[dict]]) -> str:
    doc = {"format": 1, "note": ANCHOR_NOTE}
    for name in sorted(chains):
        doc[name] = head_anchor(chains[name])
    return json.dumps(doc, indent=2, sort_keys=True,
                      ensure_ascii=False) + "\n"


def check_anchors(anchor_text: str, chains: dict[str, list[dict]]) -> None:
    """Raise ChainError if any chain's head/count differs from anchor."""
    try:
        doc = json.loads(anchor_text)
    except json.JSONDecodeError as exc:
        raise ChainError(f"{ANCHOR_FILENAME}: invalid JSON: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("format") != 1:
        raise ChainError(f"{ANCHOR_FILENAME}: unknown anchor format")
    for name, entries in chains.items():
        want = head_anchor(entries)
        got = doc.get(name)
        if got != want:
            raise ChainError(
                f"{ANCHOR_FILENAME}: {name} anchor {got!r} != current "
                f"{want!r} — chain was truncated, rewritten, or entries "
                "were appended without regenerating anchors")
