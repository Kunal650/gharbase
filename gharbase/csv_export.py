"""CSV export (Wave 13, Task 103) — formula-safe download.

The JSON table export existed first; this is the spreadsheet-shaped
twin. It reuses the exact same read path (``describe_table`` +
``list_rows`` through the caller's actor), so permissions, owner-only
filtering and hidden-column redaction are identical — a member never
exports a hidden column or another owner's row, and a write-only
drop-box actor who cannot read the table cannot export it either.

Every cell — header included — goes through
``csv_import.formula_safe_cell`` (the tested Task 95 contract): a text
cell a spreadsheet might execute (leading ``=``/``@``/``|``, or
non-numeric ``+``/``-``, after any whitespace/control prefix such as
tab, form feed or NBSP — Audit3 L6) is prefixed with a single quote
so Excel/Sheets/LibreOffice show it as text. Plain signed numbers
stay numbers. Standard CSV quoting still applies on top, so commas, quotes
and newlines inside a cell cannot break the row shape.

Caps are honest, never silent: at most ``MAX_CSV_EXPORT_ROWS`` rows
(same 10,000 as JSON export and CSV import) and at most
``MAX_CSV_EXPORT_BYTES`` of output. When either cap cuts the file,
``render_csv`` reports ``truncated=True`` and the HTTP layer surfaces
exported/total/truncated in response headers and the audit log; the
dashboard shows the truncation in Hindi instead of pretending the
file is complete.

Output is UTF-8 with a BOM and CRLF line endings so Excel on Windows
opens Hindi text correctly without an import wizard. The BOM is a
display hint only — GharBase's own CSV import strips it.
"""

from __future__ import annotations

import csv
import io
from typing import Any, Iterable, Sequence

from .csv_import import formula_safe_cell

__all__ = [
    "MAX_CSV_EXPORT_ROWS",
    "MAX_CSV_EXPORT_BYTES",
    "render_csv",
    "export_columns",
]

MAX_CSV_EXPORT_ROWS = 10_000
MAX_CSV_EXPORT_BYTES = 16 * 1024 * 1024


def export_columns(described_columns: Sequence[dict], *,
                   is_admin: bool) -> list[str]:
    """Column order for the CSV header.

    ``described_columns`` must come from ``describe_table`` for the
    exporting actor, which already drops hidden columns for
    non-admins — so the header can never name a column the actor may
    not see. ``owner_id`` is admin-only here (a member's own rows all
    carry their own id; other owners' ids are not theirs to export).
    """
    # Fuzz round 9 (Task 368): None/str/missing-name shapes crashed
    # untyped; described columns are a list of dicts with str names.
    if not isinstance(is_admin, bool):
        raise ValueError("is_admin must be a bool")
    # Fuzz round 34: evil list/dict/str subclasses raised raw
    # from __iter__/get/__len__; only plain shapes describe.
    if type(described_columns) not in (list, tuple):
        raise ValueError("described_columns must be a list")
    for col in described_columns:
        if type(col) is not dict \
                or type(col.get("name")) is not str \
                or not col["name"] or len(col["name"]) > 256:
            raise ValueError("described column needs a name")
        try:
            col["name"].encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("described column needs a name") from None
    # Fuzz round 28 (Task 472): a described column flagged hidden
    # (any truthy shape) never reaches a non-admin header even if
    # describe_table failed to drop it, and duplicate/system names
    # would shadow the id/owner/timestamp columns added here.
    seen = {"id", "owner_id", "created_at", "updated_at"}
    for col in described_columns:
        if col["name"] in seen:
            raise ValueError("described column name is reserved")
        seen.add(col["name"])
    names = ["id"]
    if is_admin:
        names.append("owner_id")
    def _hidden(col) -> bool:
        # Fuzz round 34: an evil hidden flag whose truthiness
        # raises must fail closed (column dropped for members),
        # never leak or crash.
        try:
            return bool(col.get("hidden"))
        except Exception:
            return True
    names.extend(c["name"] for c in described_columns
                 if is_admin or not _hidden(c))
    names.extend(["created_at", "updated_at"])
    return names


def render_csv(columns: Sequence[str], rows: Iterable[dict], *,
               max_rows: int = MAX_CSV_EXPORT_ROWS,
               max_bytes: int = MAX_CSV_EXPORT_BYTES) -> dict:
    """Render rows to CSV bytes under the row/byte caps.

    Returns ``{"body": bytes, "exported_rows": int,
    "truncated": bool}``. ``truncated`` is True when a cap stopped
    the render before every supplied row was written; the caller
    compares against the table total for the final word.
    """
    # Fuzz round 9: columns="title" rendered one column per char,
    # None/dict/str rows and NaN/str caps crashed untyped, and a
    # lone-surrogate cell crashed utf-8 encode. Validate shapes;
    # surrogate cells export as U+FFFD instead of a 500.
    if type(columns) not in (list, tuple) or not columns \
            or len(columns) > 512 or any(
                type(c) is not str or not c or len(c) > 256
                for c in columns):
        raise ValueError("columns must be a non-empty list of names")
    for c in columns:
        try:
            c.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("column name not encodable") from None
    if len(set(columns)) != len(columns):
        # Fuzz round 28: duplicate headers shadow each other.
        raise ValueError("columns must not repeat")
    if isinstance(rows, (dict, str, bytes)) or rows is None:
        raise ValueError("rows must be an iterable of dicts")
    try:
        row_iter = iter(rows)
    except Exception:
        # Fuzz round 34: evil iterable __iter__ raised RuntimeError.
        raise ValueError("rows must be an iterable of dicts") from None
    if isinstance(max_rows, bool) or not isinstance(max_rows, int) \
            or not (0 <= max_rows <= 1_000_000):
        raise ValueError("max_rows sahi nahi hai")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) \
            or not (64 <= max_bytes <= 256 * 1024 * 1024):
        raise ValueError("max_bytes sahi nahi hai")
    # Audit6 data-M3: rows may be a lazy page generator; accumulate
    # encoded line chunks only, bounded by max_bytes, instead of a
    # full StringIO plus a full encode copy of it.
    chunks: list[bytes] = [b"\xef\xbb\xbf"]
    header_io = io.StringIO(newline="")
    csv.writer(header_io, lineterminator="\r\n",
               quoting=csv.QUOTE_MINIMAL).writerow(
        [formula_safe_cell(c) for c in columns])
    header = header_io.getvalue().encode("utf-8")
    chunks.append(header)
    exported = 0
    # BOM (3 bytes) + header already written; count bytes, not chars,
    # because Hindi text is 3 bytes per Devanagari code point.
    size = 3 + len(header)
    # Audit16 data-L5: the header alone can exceed a small
    # caller-set max_bytes; that is truncation too, reported
    # even with zero rows (the header itself is still emitted
    # -- a headerless CSV is useless -- so the body may exceed
    # max_bytes by the header; it is never silent).
    truncated = size > max_bytes
    for row in row_iter:
        if type(row) is not dict:
            # Fuzz round 34: evil dict get() raised raw mid-render.
            raise ValueError("rows must be dicts")
        if exported >= max_rows:
            truncated = True
            break
        line_io = io.StringIO(newline="")
        csv.writer(line_io, lineterminator="\r\n",
                   quoting=csv.QUOTE_MINIMAL).writerow(
            [formula_safe_cell(row.get(c)) for c in columns])
        line = line_io.getvalue().encode("utf-8", "replace")
        if size + len(line) > max_bytes:
            truncated = True
            break
        chunks.append(line)
        size += len(line)
        exported += 1
    body = b"".join(chunks)
    return {"body": body, "exported_rows": exported,
            "truncated": truncated}
