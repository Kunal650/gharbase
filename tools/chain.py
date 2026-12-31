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
import re
import unicodedata

GENESIS_HASH = "0" * 64


class ChainError(ValueError):
    """Chain, format, or validation failure. Message says what broke."""


def canonical(entry: dict) -> str:
    """Deterministic JSON: sorted keys, no spaces, UTF-8 text kept as-is.

    Fuzz round 7: absurd in-memory shapes (non-dict, lone surrogates,
    >4300-digit ints, NaN, int keys, deep nesting) refuse typed --
    a canonical form that cannot encode as UTF-8 must never be
    hashed or appended."""
    if not isinstance(entry, dict):
        raise ChainError(f"entry must be a JSON object, got {type(entry).__name__}")
    try:
        out = json.dumps(entry, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False, allow_nan=False)
        out.encode("utf-8")
    except (ValueError, TypeError, RecursionError,
            UnicodeEncodeError) as exc:
        raise ChainError(f"entry is not canonicalisable: {exc}") from None
    # json silently stringifies int keys; a chain entry key is a str.
    if any(not isinstance(k, str) for k in entry):
        raise ChainError("entry keys must be strings")
    return out


def entry_hash(entry: dict) -> str:
    """SHA-256 of the entry's canonical form, excluding its own ``hash``."""
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()


_PREFIX_RE = re.compile(r"^[A-Z][A-Z0-9]{0,7}$")


def entry_id_for(prefix: str, seq: int) -> str:
    if not isinstance(prefix, str) or not _PREFIX_RE.match(prefix):
        raise ChainError(f"invalid entry-id prefix ({type(prefix).__name__})")
    if isinstance(seq, bool) or not isinstance(seq, int) \
            or not 1 <= seq <= 999999999:
        raise ChainError(f"invalid entry seq ({type(seq).__name__})")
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
    """Read a JSONL file. Missing file -> []. Blank/invalid lines fail.

    Audit11 L1: invalid UTF-8 bytes in the file raised raw
    UnicodeDecodeError (tool CLIs tracebacked instead of refusing
    cleanly); it is a ChainError like every other corrupt-chain
    shape. A lone-surrogate JSON escape ("\\ud800") parses as a
    string here and is refused typed by canonical()/verify_chain()
    when the entry is hashed."""
    if isinstance(path, str):
        try:
            path.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ChainError(
                f"chain path is not encodable: {exc}") from None
    try:
        exists = os.path.exists(path)
    except (UnicodeEncodeError, ValueError) as exc:
        raise ChainError(f"chain path is not encodable: {exc}") from None
    if not exists:
        return []
    entries = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line_no, line in enumerate(fh, start=1):
                line = line.strip()
                if not line:
                    raise ChainError(
                        f"{path}:{line_no}: blank line in JSONL")
                try:
                    obj = strict_loads(line)
                except ValueError as exc:
                    raise ChainError(
                        f"{path}:{line_no}: invalid JSON: {exc}") from exc
                if not isinstance(obj, dict):
                    raise ChainError(
                        f"{path}:{line_no}: line is not a JSON object")
                entries.append(obj)
    except UnicodeDecodeError as exc:
        raise ChainError(f"{path}: invalid UTF-8: {exc}") from None
    except UnicodeEncodeError as exc:
        raise ChainError(f"chain path is not encodable: {exc}") from None
    return entries


def verify_chain(entries: list[dict], prefix: str) -> None:
    """Raise ChainError if any entry was edited, deleted, or reordered."""
    if not isinstance(entries, list) or \
            any(not isinstance(e, dict) for e in entries):
        raise ChainError("chain entries must be a list of JSON objects")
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
    if not isinstance(entries, list) or \
            any(not isinstance(e, dict) for e in entries) \
            or not isinstance(fields, dict):
        raise ChainError("seal needs a list of entries and a fields object")
    if entries and not isinstance(entries[-1].get("hash"), str):
        raise ChainError("last entry has no hash to chain from")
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
    newline first so the new entry starts on its own line.

    Audit11 L1: canonicalise BEFORE touching the filesystem -- a
    lone-surrogate entry refuses typed (ChainError) without
    creating/truncating anything, and a surrogate path likewise
    refuses typed instead of raw UnicodeEncodeError."""
    line = canonical(entry)
    if isinstance(path, str):
        try:
            path.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ChainError(
                f"chain path is not encodable: {exc}") from None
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
        fh.write(prefix + line + "\n")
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
    if isinstance(path, str):
        try:
            path.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ChainError(
                f"chain path is not encodable: {exc}") from None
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


# Audit24 platform L4: strip the wider spoof set too --
# C0/C1 controls (incl. ANSI ESC; tab/newline/CR keep their
# existing flattening), soft hyphen, CGJ, Arabic letter
# mark, Hangul/Khmer/Mongolian fillers + inherent vowels,
# bidi/zero-width controls, variation selectors (incl.
# supplementary), tag characters, default-ignorables.
_INVISIBLE = dict.fromkeys(
    [*range(0x00, 0x09), 0x0B, 0x0C, *range(0x0E, 0x20),
     *range(0x7F, 0xA0),
     0x00AD, 0x034F, 0x061C, 0x115F, 0x1160, 0x17B4, 0x17B5,
     *range(0x180B, 0x1810),
     *range(0x200B, 0x2010), *range(0x202A, 0x202F),
     *range(0x2060, 0x2065), *range(0x2066, 0x2070),
     0x3164, *range(0xFE00, 0xFE10), 0xFEFF, 0xFFA0,
     # Audit26 platform L2: next format/invisible set --
     # U+2065, specials U+FFF0-FFF8, interlinear annotation
     # U+FFF9-FFFB, object replacement U+FFFC, shorthand
     # controls U+1BCA0-1BCA3, musical begin/end
     # U+1D173-1D17A + combining stem U+1D165, Egyptian
     # joiner U+13430, language tag + tag chars
     # U+E0000-E007F. Visible-width spaces (U+00A0 etc.)
     # stay: they render as space in legit Hindi/typography
     # and are not invisible format chars.
     0x2065, *range(0xFFF0, 0xFFFD),
     *range(0x1BCA0, 0x1BCA4), *range(0x1D173, 0x1D17B),
     0x1D165, 0x13430,
     # Audit27 platform L3: the remaining Unicode format
     # (Cf) chars -- Arabic/Syriac/Kaithi format marks and
     # Egyptian hieroglyph joiner/format controls. With
     # the sets above this covers every Cf codepoint in
     # the runtime Unicode data plus the tag plane
     # (U+E0000-E007F below); the test sweeps category Cf
     # whole so a Unicode-data bump cannot silently
     # reopen the class.
     *range(0x0600, 0x0606), 0x06DD, 0x070F,
     0x0890, 0x0891, 0x08E2, 0x110BD, 0x110CD,
     *range(0x13431, 0x13440),
     *range(0xE0000, 0xE0080),
     *range(0xE0100, 0xE01F0)], None)


# Audit28 platform L3: private-use (Co), unassigned/
# noncharacter (Cn) and enclosing-mark (Me) chars strip
# by Unicode category, not enumeration -- PUA icon-font
# glyphs, noncharacters invalid for XML/UTF-8 interchange
# and enclosing-mark altered glyphs cannot ride into
# generated public Markdown. Legit text is untouched:
# Hindi matra/virama/nukta/candrabindu are Mc/Mn, letters
# Lo, digits Nd -- none is Co/Cn/Me. ASCII fast path.
def _strip_md_spoof_categories(text: str) -> str:
    if text.isascii():
        return text
    return "".join(
        ch for ch in text
        if unicodedata.category(ch) not in ("Co", "Cn", "Me"))


def md_escape(text) -> str:
    """Escape untrusted entry text for generated public Markdown
    (audit M10 + audit2 M9/M13): no link/image syntax, no raw HTML or
    entities, no autolinked URL, no @mention, no #ref, no emphasis or
    heading spoof, no table break, no bidi/zero-width spoofing.
    Backslash first so escapes cannot be pre-escaped away; & becomes
    &amp; so an entity like &#115; renders literally, never decoded."""
    text = _md_text(text)
    out = _strip_md_spoof_categories(
        text.translate(_INVISIBLE))
    # Fuzz round 7: lone surrogates cannot encode as UTF-8; replace
    # them so generated Markdown always writes cleanly.
    out = out.encode("utf-8", errors="replace").decode("utf-8")
    out = out.replace("&", "&amp;")
    out = out.replace("\\", "\\\\")
    # Audit24 L4: "$" too -- $$...$$/$...$ math delimiters
    # must render literally, never as typeset math.
    for ch in ("`", "[", "]", "<", ">", "|", "*", "_", "~", "#", "@",
               "!", "(", ")", ":", "$"):
        out = out.replace(ch, "\\" + ch)
    # Audit13 L9: GitHub-flavoured Markdown autolinks a bare
    # www.<host> even with no scheme colon to escape. Escaping
    # the dot renders "www." literally and breaks the autolink;
    # done after backslash doubling so this escape survives.
    out = re.sub(r"(?i)www\.", lambda m: m.group(0)[:-1] + "\\.", out)
    # Audit25 platform L6: U+2028/U+2029 line/paragraph
    # separators flatten like newlines (the invisible set
    # above already strips U+2061/U+2063/U+180E/U+115F/
    # U+FFA0 since Audit24 L4).
    out = out.replace("\r\n", " ").replace("\n", " ").replace("\r", " ") \
        .replace("\u2028", " ").replace("\u2029", " ")
    # Fuzz round 29: a 100k field rendered unbounded into generated
    # public Markdown; upstream field caps are far below 8192.
    # Byte-identical with gharbase/board.py _md_escape.
    return out[:8192]


def md_code_escape(text) -> str:
    """Escape untrusted text placed inside a `code span` (audit2 M13):
    backslash escapes do NOT work inside code spans, so backticks and
    invisible controls are removed and newlines flattened instead."""
    out = _strip_md_spoof_categories(
        _md_text(text).translate(_INVISIBLE))
    out = out.encode("utf-8", errors="replace").decode("utf-8")
    # Audit24 L4: "$" escaped here too, so a code-escaped
    # value can never carry live math delimiters either.
    out = out.replace("`", "").replace("$", "\\$") \
        .replace("\r\n", " ") \
        .replace("\n", " ").replace("\r", " ") \
        .replace("\u2028", " ").replace("\u2029", " ")
    return out[:8192]  # fuzz round 29: bounded like md_escape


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


_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_CHAIN_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")


def _md_text(text) -> str:
    """Fuzz round 16 (Task 424): absurd values (bytes/containers/
    huge ints) render as the placeholder, never str() nonsense
    or a raw int-digit-limit ValueError. Mirror of board.py."""
    if text is None:
        return "—"
    if isinstance(text, bool) or isinstance(text, (int, float)):
        return str(text) if abs(text) < 10 ** 15 else "—"
    if not isinstance(text, str):
        return "—"
    # Fuzz round 28 (Task 472): an absurd field rendered unbounded
    # into generated public Markdown; upstream field caps are far
    # below this, so only a poisoned direct call truncates.
    return text[:8192]


def head_anchor(entries: list[dict]) -> dict:
    if not isinstance(entries, list) or \
            any(not isinstance(e, dict) for e in entries):
        raise ChainError("anchor entries must be a list of JSON objects")
    head = entries[-1].get("hash") if entries else GENESIS_HASH
    # Fuzz round 16: a surrogate/overlong/non-hex head rendered
    # into HEAD-ANCHORS.json unencodable or meaningless.
    if not isinstance(head, str) or not _HASH_RE.match(head):
        raise ChainError("last entry has no valid hash to anchor")
    return {"entries": len(entries), "head": head}


def render_anchors(chains: dict[str, list[dict]]) -> str:
    if not isinstance(chains, dict) or any(
            not isinstance(k, str) or not _CHAIN_NAME_RE.match(k)
            for k in chains):
        raise ChainError("chains must be an object of entry lists")
    doc = {"format": 1, "note": ANCHOR_NOTE}
    for name in sorted(chains):
        doc[name] = head_anchor(chains[name])
    return json.dumps(doc, indent=2, sort_keys=True,
                      ensure_ascii=False) + "\n"


def check_anchors(anchor_text: str, chains: dict[str, list[dict]]) -> None:
    """Raise ChainError if any chain's head/count differs from anchor."""
    if not isinstance(anchor_text, str) or not isinstance(chains, dict):
        raise ChainError(f"{ANCHOR_FILENAME}: anchor text/chains malformed")
    try:
        doc = json.loads(anchor_text)
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ChainError(f"{ANCHOR_FILENAME}: invalid JSON: {exc}") from exc
    if not isinstance(doc, dict) or isinstance(doc.get("format"), bool) \
            or doc.get("format") != 1:
        raise ChainError(f"{ANCHOR_FILENAME}: unknown anchor format")
    if any(not isinstance(k, str) or not _CHAIN_NAME_RE.match(k)
           for k in chains):
        raise ChainError(f"{ANCHOR_FILENAME}: chain name malformed")
    for name, entries in chains.items():
        want = head_anchor(entries)
        got = doc.get(name)
        if got != want:
            raise ChainError(
                f"{ANCHOR_FILENAME}: {name} anchor {got!r} != current "
                f"{want!r} — chain was truncated, rewritten, or entries "
                "were appended without regenerating anchors")
