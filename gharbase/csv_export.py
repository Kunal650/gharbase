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
    names = ["id"]
    if is_admin:
        names.append("owner_id")
    names.extend(c["name"] for c in described_columns)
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
    truncated = False
    # BOM (3 bytes) + header already written; count bytes, not chars,
    # because Hindi text is 3 bytes per Devanagari code point.
    size = 3 + len(header)
    for row in rows:
        if exported >= max_rows:
            truncated = True
            break
        line_io = io.StringIO(newline="")
        csv.writer(line_io, lineterminator="\r\n",
                   quoting=csv.QUOTE_MINIMAL).writerow(
            [formula_safe_cell(row.get(c)) for c in columns])
        line = line_io.getvalue().encode("utf-8")
        if size + len(line) > max_bytes:
            truncated = True
            break
        chunks.append(line)
        size += len(line)
        exported += 1
    body = b"".join(chunks)
    return {"body": body, "exported_rows": exported,
            "truncated": truncated}
