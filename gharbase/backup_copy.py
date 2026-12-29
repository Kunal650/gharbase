"""Task 119: backup ki dusri copy — USB / dusri disk / dusre folder me.

Operator khud destination folder chunta hai (CLI --to). Tool:
- source backup ko KABHI delete/move nahi karta, sirf padhta hai;
- copy ke baad SHA-256 hash mila kar verify karta hai — hash na mile to
  aadhi copy hata kar Hindi me saaf failure deta hai;
- destination me retention: sirf gharbase-backup-*.zip/.gbenc naam wali
  purani copies me se naye N rakhta hai, baaki files ko haath nahi lagata.
  Audit15 L7: source ka naam pattern se na mile (my-backup.zip) to copy
  gharbase-backup-<source-mtime-stamp>.zip/.gbenc naam se jaati hai,
  taaki woh bhi keep-N me gini aur prune ho -- manual-naam copies
  retention se bahar badhti nahi rehti;
- symlink care: source/destination ke kisi bhi parent component mein
  symlink ho to bhi mana (Audit6 L8) — copy chupke se kahin aur
  nahi jayegi; asli raasta dijiye;
- maujooda alag file overwrite nahi hoti.

Plain backup encrypted nahi hota: dusri copy bhi private jagah rakho.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Audit8 L6: case-insensitive -- a copied "...ZIP" was accepted as a
# source but never matched retention, so keep was not honoured.
_COPY_NAME_RE = re.compile(
    r"^gharbase-backup-(scheduled-)?([0-9TZ.\-]+)\.(zip|gbenc)\Z",
    re.IGNORECASE)
_ALLOWED_SUFFIXES = (".zip", ".gbenc")


class BackupCopyError(Exception):
    """Hindi-first failure; message_hi dashboard/CLI dono ke liye."""

    def __init__(self, message_hi: str, message_en: str = ""):
        super().__init__(message_hi)
        self.message_hi = message_hi
        self.message_en = message_en or message_hi


def _symlink_component(path: Path, *, include_self: bool) -> Path | None:
    """First symlink among path's components (Audit6 L8).

    Checking only the final component let ``linkparent/sub`` copy
    through a symlinked parent, against this module's own claim.
    The filesystem root/anchor is not a component."""
    # Fuzz round 21 (Task 444): absurd path shapes crashed .parts
    # raw; refuse typed like every other copy refusal.
    if not isinstance(path, Path):
        raise BackupCopyError(
            "Backup raasta sahi nahi hai. Kuch copy nahi hua.",
            "Backup path must be a filesystem path.")
    parts = path.parts
    current = Path(parts[0]) if parts else Path(".")
    start = 1 if path.is_absolute() else 0
    last = len(parts) if include_self else len(parts) - 1
    for index in range(start, last):
        current = current / parts[index] if index else Path(parts[index])
        if current.is_symlink():
            return current
    return None


def _sha256(path: Path) -> str:
    # Fuzz round 21: an int path was read as a raw fd number.
    if not isinstance(path, Path):
        raise BackupCopyError(
            "Backup raasta sahi nahi hai. Kuch copy nahi hua.",
            "Backup path must be a filesystem path.")
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def copy_backup(source: str | Path, dest_dir: str | Path,
                keep: int = 7) -> dict:
    """Copy one backup file to dest_dir, verify hash, apply retention.

    Returns {source, destination, bytes, sha256, already_present,
    pruned: [names]}. Raises BackupCopyError (Hindi) on any refusal;
    the source file is never modified or deleted.
    """
    if not isinstance(keep, int) or isinstance(keep, bool) \
            or not 1 <= keep <= 100:
        raise BackupCopyError(
            "कितनी copies रखनी हैं, वह 1 से 100 के बीच होना चाहिए।",
            "keep must be between 1 and 100.")
    # Fuzz round 6 (Task 336): non-path source/dest raised raw
    # TypeError from Path(); refuse typed like every other refusal.
    try:
        src = Path(os.fspath(source))
        dest = Path(os.fspath(dest_dir))
    except (TypeError, ValueError):
        raise BackupCopyError(
            "Backup file aur dusre folder ka raasta sahi nahi hai. "
            "Kuch copy nahi hua.",
            "Source and destination must be filesystem paths.") from None
    if not isinstance(os.fspath(source), str) \
            or not isinstance(os.fspath(dest_dir), str):
        raise BackupCopyError(
            "Backup file aur dusre folder ka raasta sahi nahi hai. "
            "Kuch copy nahi hua.",
            "Source and destination must be text paths.")
    # Audit17 platform L8: an empty or '.'-only destination is
    # Path('.') -- the CWD -- so the "second copy" landed in the
    # current folder and retention deleted pattern files there.
    # Refuse typed, for source and destination alike, before
    # anything is read, created or pruned.
    for _raw, _what_hi, _what_en in (
            (os.fspath(source), "Backup file", "Source"),
            (os.fspath(dest_dir), "Dusra folder", "Destination")):
        if not _raw.strip() or _raw.strip() in (".", "./"):
            raise BackupCopyError(
                f"{_what_hi} ka raasta khaali hai — asal folder "
                "ka poora raasta dijiye. Kuch copy nahi hua.",
                f"{_what_en} path is empty or '.'; name a real "
                "folder. Nothing was copied.")
    if _symlink_component(src, include_self=False) is not None:
        raise BackupCopyError(
            "Backup file ke raaste mein ek link (symlink) folder hai "
            "— suraksha ke liye copy nahi ki gayi. Asli folder ka "
            "raasta dijiye.",
            "Source path has a symlinked parent; refusing to copy.")
    if src.is_symlink():
        raise BackupCopyError(
            "Backup file एक link (symlink) है, असली file नहीं — "
            "सुरक्षा के लिए copy नहीं की गई। असली backup file का "
            "रास्ता दीजिए।",
            "Source is a symlink; refusing to copy.")
    if not src.is_file():
        raise BackupCopyError(
            f"Backup file नहीं मिली: {src} — पहले backup बनाइए, "
            "फिर copy कीजिए। कुछ copy नहीं हुआ।",
            f"Backup file not found: {src}")
    if src.suffix.lower() not in _ALLOWED_SUFFIXES:
        raise BackupCopyError(
            "यह backup file नहीं लगती (.zip या .gbenc होना चाहिए)। "
            "कुछ copy नहीं हुआ।",
            "Source must be a .zip or .gbenc backup.")

    # Symlink care: destination folder ya uska koi parent link ho to
    # mana (Audit6 L8) — operator ko asli jagah dikhni chahiye.
    if _symlink_component(dest, include_self=False) is not None:
        raise BackupCopyError(
            "Dusre folder ke raaste mein ek link (symlink) folder hai "
            "— asli folder ka raasta dijiye taaki copy wahin jaye "
            "jahan aap samajhte hain.",
            "Destination path has a symlinked parent; refusing.")
    if dest.is_symlink():
        raise BackupCopyError(
            "दूसरा folder एक link (symlink) है — असली folder का "
            "रास्ता दीजिए ताकि copy वहीं जाए जहाँ आप समझते हैं।",
            "Destination folder is a symlink; refusing.")
    # Audit17 L8: the same CWD destination spelled any other way
    # (absolute CWD, sub/..) is refused too -- retention must
    # never delete pattern files in the working folder.
    try:
        if dest.resolve() == Path.cwd().resolve():
            raise BackupCopyError(
                "Dusra folder wahi hai jahan program chal raha "
                "hai — USB ya dusri disk ka folder chuniye. "
                "Kuch copy nahi hua.",
                "Destination is the current working folder; "
                "choose a real second folder.")
    except OSError:
        pass  # mkdir below surfaces any real path problem typed
    try:
        dest.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise BackupCopyError(
            f"दूसरा folder नहीं बन पाया ({dest}): {exc} — USB लगी "
            "है? जगह खाली है? कुछ copy नहीं हुआ, असली backup "
            "सुरक्षित है।",
            f"Cannot create destination folder: {exc}") from exc
    if not dest.is_dir():
        raise BackupCopyError(
            f"दूसरी जगह folder नहीं है: {dest} — कुछ copy नहीं हुआ।",
            "Destination is not a folder.")

    src_resolved = src.resolve()
    dest_resolved = dest.resolve()
    # Audit15 platform L7: a non-pattern source name (my-backup.zip)
    # used to land under that name and escape keep-N retention
    # forever (never counted, never pruned). Land it under the
    # canonical pattern instead, stamped with the source mtime
    # (capped at now, so a future-dated source cannot mint a
    # future-dated copy retention then refuses to prune; the
    # stamp is deterministic, so re-copying the same unchanged
    # source is already_present, not a fresh duplicate).
    if _COPY_NAME_RE.match(src.name):
        dest_name = src.name
    else:
        stamp_at = min(src_resolved.stat().st_mtime,
                       datetime.now(timezone.utc).timestamp())
        stamp = datetime.fromtimestamp(
            stamp_at, timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
        dest_name = f"gharbase-backup-{stamp}{src.suffix.lower()}"
    final = dest_resolved / dest_name
    if final == src_resolved or dest_resolved == src_resolved.parent:
        raise BackupCopyError(
            "दूसरा folder वही है जहाँ backup पहले से है — copy का "
            "कोई मतलब नहीं। USB या दूसरी disk का folder चुनिए।",
            "Destination is the source folder itself.")
    if final.is_symlink():
        raise BackupCopyError(
            "दूसरे folder में उसी नाम की एक link file है — सुरक्षा "
            "के लिए copy नहीं की गई। वह link हटाकर फिर कोशिश "
            "कीजिए। असली backup सुरक्षित है।",
            "Destination file is a symlink; refusing.")

    src_hash = _sha256(src_resolved)
    size = src_resolved.stat().st_size
    already = False
    if final.is_file():
        if _sha256(final) == src_hash:
            already = True
            # Audit8 L6: an already-present copy kept whatever loose
            # mode it had (0644 = world-readable plain backup).
            # Tighten it like a fresh copy; refuse loudly if we cannot.
            try:
                os.chmod(final, 0o600)
            except OSError as exc:
                raise BackupCopyError(
                    "Copy pehle se maujood hai par uski permission "
                    f"private (0600) nahi ho payi: {exc} — plain "
                    "backup dusre users ko dikh sakta hai, khud "
                    "permission theek kijiye.",
                    f"Existing copy permissions could not be "
                    f"tightened: {exc}") from exc
        else:
            raise BackupCopyError(
                f"दूसरे folder में '{dest_name}' नाम की अलग file "
                "पहले से है — उसे मिटाकर ऊपर नहीं लिखा जाएगा। "
                "नाम बदलिए या वह file हटाकर फिर कोशिश कीजिए। "
                "असली backup सुरक्षित है।",
                "A different file with the same name exists at "
                "destination; refusing to overwrite.")

    if not already:
        fd, tmp_name = tempfile.mkstemp(
            prefix=".gharbase-copy-", dir=dest_resolved)
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as out, \
                    open(src_resolved, "rb") as inp:
                shutil.copyfileobj(inp, out, 1024 * 1024)
                out.flush()
                os.fsync(out.fileno())
            if _sha256(tmp) != src_hash:
                raise BackupCopyError(
                    "Copy के बाद hash नहीं मिला — copy बिगड़ी हुई "
                    "है, इसलिए हटा दी गई। असली backup सुरक्षित "
                    "है। USB/disk जाँचकर फिर कोशिश कीजिए।",
                    "Hash mismatch after copy; copy removed.")
            os.chmod(tmp, 0o600)
            # Audit8 L6: never-overwrite placement. os.replace would
            # silently overwrite a different file that appeared at
            # the destination after the exists-check. Hard-link is
            # atomic and fails if the name was taken; filesystems
            # without hard links (FAT/exFAT USB) fall back to an
            # O_EXCL copy, which also cannot overwrite.
            try:
                os.link(tmp, final)
            except FileExistsError:
                if final.is_file() and not final.is_symlink() \
                        and _sha256(final) == src_hash:
                    os.chmod(final, 0o600)
                    already = True
                else:
                    raise BackupCopyError(
                        f"Dusre folder mein '{dest_name}' naam ki "
                        "alag file aa gayi hai — use mitakar upar "
                        "nahi likha gaya. Asli backup surakshit hai.",
                        "A different file appeared at destination; "
                        "refusing to overwrite.")
            except OSError:
                fd2 = os.open(final, os.O_WRONLY | os.O_CREAT
                              | os.O_EXCL, 0o600)
                try:
                    with os.fdopen(fd2, "wb") as out2, \
                            open(tmp, "rb") as inp2:
                        shutil.copyfileobj(inp2, out2, 1024 * 1024)
                        out2.flush()
                        os.fsync(out2.fileno())
                except BaseException:
                    final.unlink(missing_ok=True)
                    raise
                if _sha256(final) != src_hash:
                    final.unlink(missing_ok=True)
                    raise BackupCopyError(
                        "Copy ke baad hash nahi mila — copy hata di "
                        "gayi. Asli backup surakshit hai.",
                        "Hash mismatch after copy; copy removed.")
            tmp.unlink(missing_ok=True)
        except BackupCopyError:
            tmp.unlink(missing_ok=True)
            raise
        except OSError as exc:
            tmp.unlink(missing_ok=True)
            raise BackupCopyError(
                f"Copy नहीं हो पाई: {exc} — USB लगी है? जगह "
                "खाली है? असली backup सुरक्षित है, कुछ नहीं "
                "मिटा।",
                f"Copy failed: {exc}") from exc

    pruned = _apply_retention(dest_resolved, keep, protect=final)
    return {
        "source": str(src_resolved),
        "destination": str(final),
        "bytes": size,
        "sha256": src_hash,
        "already_present": already,
        "pruned": pruned,
    }


def _name_stamp(name: str) -> str:
    """Timestamp portion of a backup-copy name ('' if unparseable).
    Generated stamps (%Y%m%dT%H%M%S.%fZ) sort lexicographically."""
    if not isinstance(name, str):
        return ""  # fuzz round 15: absurd name, no stamp
    m = _COPY_NAME_RE.match(name)
    return m.group(2) if m else ""


_STAMP_FORMATS = ("%Y%m%dT%H%M%S.%fZ", "%Y%m%dT%H%M%SZ",
                  "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ",
                  "%Y-%m-%d")


def _parse_stamp(name: str):
    """Real datetime of a copy-name stamp, or None when the
    stamp is not a real date (Audit19 platform L6: month 13 /
    day 40 sorted after every legit stamp and string-compared
    as future-dated, so it was protected forever and never
    retention-managed)."""
    stamp = _name_stamp(name)
    if not stamp:
        return None
    for fmt in _STAMP_FORMATS:
        try:
            return datetime.strptime(stamp, fmt).replace(
                tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _is_future_dated(entry: Path) -> bool:
    """Audit7 L10: a planted future-mtime/future-named copy must not
    displace legit copies from retention. Anything dated more than
    two days ahead (name stamp or mtime -- clock skew grace) is
    left completely alone: not counted toward ``keep``, never
    pruned by us."""
    # Fuzz round 21: absurd entries crashed .name raw; anything
    # unparseable is left completely alone (future-dated verdict).
    if not isinstance(entry, Path):
        return True
    horizon = datetime.now(timezone.utc) + timedelta(days=2)
    if _name_stamp(entry.name):
        parsed = _parse_stamp(entry.name)
        if parsed is None:
            # Invalid-date stamp: not future-dated, not
            # protected -- retention counts/prunes it (sorted
            # oldest below, so it cannot displace legit copies).
            return False
        if parsed > horizon:
            return True
    try:
        return entry.stat().st_mtime > horizon.timestamp()
    except OSError:
        return False


def _apply_retention(dest: Path, keep: int, protect: Path) -> list[str]:
    """Keep newest `keep` gharbase-backup-* copies; delete older ones.

    Only regular files matching the backup naming pattern are ever
    deleted — never symlinks, never other files, never the copy just
    made. Deletion failures are reported, not hidden.

    Audit7 L10: ordering is by the NAME timestamp, not mtime (mtime
    is whatever a shared/USB destination says it is), and
    future-dated files neither count toward ``keep`` nor get
    pruned, so planted 2099 files cannot push the legit newest
    copy out."""
    # Fuzz round 21: keep=0/-1/True sliced candidates nonsense-
    # wise and still deleted; validate before touching anything.
    if not isinstance(dest, Path) or not isinstance(protect, Path) \
            or isinstance(keep, bool) or not isinstance(keep, int) \
            or not 1 <= keep <= 100:
        raise BackupCopyError(
            "कितनी copies रखनी हैं, वह 1 से 100 के बीच होना चाहिए।",
            "keep must be between 1 and 100.")
    candidates = []
    for entry in dest.iterdir():
        if entry.is_symlink() or not entry.is_file():
            continue
        if not _COPY_NAME_RE.match(entry.name):
            continue
        if entry != protect and _is_future_dated(entry):
            continue
        candidates.append(entry)
    # Audit19 platform L6: invalid-date stamps sort oldest
    # (pruned first); legit dated copies keep name order.
    candidates.sort(
        key=lambda p: (_parse_stamp(p.name) is not None,
                       _name_stamp(p.name), p.name),
        reverse=True)
    # Audit5 L10: the protected (just-copied) file counts WITHIN
    # ``keep``. The old loop kept the newest ``keep`` PLUS protect,
    # so re-copying an old backup (protect = oldest) left keep+1
    # files. Now, when protect is outside the newest ``keep``, it
    # displaces the oldest of them: total kept is still ``keep``.
    keep_set = set(candidates[:keep])
    if protect in candidates and protect not in keep_set:
        keep_set = set(candidates[:keep - 1]) | {protect}
    pruned: list[str] = []
    for entry in candidates:
        if entry in keep_set:
            continue
        try:
            entry.unlink()
            pruned.append(entry.name)
        except OSError as exc:
            raise BackupCopyError(
                f"पुरानी copy '{entry.name}' नहीं मिट पाई: {exc} — "
                "नई copy बन गई है और hash से जाँची हुई है, पर "
                "पुरानी copies खुद हटानी पड़ेंगी।",
                f"Could not prune old copy {entry.name}: {exc}"
            ) from exc
    return pruned
