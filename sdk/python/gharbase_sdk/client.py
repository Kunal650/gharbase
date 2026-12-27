"""GharBase Python SDK — stdlib only (urllib), zero dependencies.

Wave 3 Task 20 of "10,000 Agents, Ek Cloud"; live-conformance fixed in
Wave 5 Task 35 against the canonical server (cookie session + CSRF
token on every mutation, raw-body file upload, /api/v1/events SSE,
column:op:JSON-value filters). Server contract is the source of truth.

    from gharbase_sdk import GharBaseClient

    gb = GharBaseClient("http://127.0.0.1:8765")
    gb.login("ram@example.com", "mera-lamba-password")
    page = gb.list_rows("grahak", filters=[("balance", "gte", 100)],
                        sort="-balance", limit=50)
    for row in page["rows"]:
        print(row["name"], row["balance"])
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, BinaryIO, Dict, Iterable, Iterator, List, Optional, Tuple, Union

from .errors import (
    GharBaseError, MfaRequiredError, NetworkError, ProtocolError,
    ValidationError, error_from_envelope,
)

__version__ = "0.2.0"

_TABLE_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")
_FILTER_OPS = {"eq", "ne", "gt", "gte", "lt", "lte", "contains", "search",
               "search_hi", "in", "is_null"}
_MAX_LIMIT = 100  # Task 12 hard clamp


@dataclass
class Event:
    """One Server-Sent Event. ``data`` is parsed JSON when possible."""

    event: str = "message"
    data: Any = None
    id: Optional[str] = None
    retry: Optional[int] = None


def _check_table(table: str) -> str:
    if not isinstance(table, str) or not _TABLE_RE.match(table):
        raise ValidationError(
            f"Invalid table name {table!r}: must match ^[a-z][a-z0-9_]{{0,62}}$")
    return table


def _check_id(value, what="id") -> str:
    text = str(value).strip()
    if not text or "/" in text or "\\" in text or text in (".", ".."):
        raise ValidationError(f"Invalid {what}: {value!r}")
    return urllib.parse.quote(text, safe="")


def _check_pagination(limit, offset):
    if limit is not None:
        if isinstance(limit, bool) or not isinstance(limit, int) \
                or not 1 <= limit <= _MAX_LIMIT:
            raise ValidationError(
                f"limit must be an int in 1..{_MAX_LIMIT}, got {limit!r}")
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValidationError(f"offset must be a non-negative int, got {offset!r}")


class GharBaseClient:
    """Client for one GharBase server (single origin).

    Auth is cookie + CSRF based (verified live, Task 35): ``setup()`` /
    ``login()`` store the session cookie and the ``csrf_token`` from the
    response; every mutating request sends ``X-CSRF-Token``.
    ``logout()`` clears both. MFA accounts (Task 92): ``login()``
    raises :class:`MfaRequiredError` carrying the challenge token
    (no session exists yet) unless ``mfa_code=`` /
    ``mfa_code_provider=`` completes the second step in the same
    call; ``complete_mfa_login()`` finishes it manually. Pass
    ``session_token=`` to resume an
    existing session (the CSRF token is then fetched lazily via
    ``/auth/me`` before the first mutation). ``api_key=`` is sent as
    ``Authorization: Bearer <key>`` on table routes only (Task 33
    server contract; scopes enforced, other routes answer 403).
    """

    def __init__(self, base_url: str, *, timeout: float = 15.0,
                 session_token: Optional[str] = None,
                 session_cookie: str = "gb_session",
                 api_key: Optional[str] = None,
                 language: str = "hi"):
        parsed = urllib.parse.urlsplit(base_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValidationError(
                f"base_url must be http(s)://host[:port], got {base_url!r}")
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.session_cookie = session_cookie
        self.api_key = api_key
        self.language = language
        self._cookies: Dict[str, str] = {}
        self._csrf_token: Optional[str] = None
        self.user: Optional[dict] = None
        if session_token:
            self._cookies[session_cookie] = session_token
        self._opener = urllib.request.build_opener()

    # -- plumbing ------------------------------------------------------

    def _headers(self, extra=None, path=""):
        headers = {
            "Accept": "application/json",
            "Accept-Language": self.language,
            "User-Agent": f"GharBase-Python-SDK/{__version__}",
        }
        if self._cookies:
            headers["Cookie"] = "; ".join(
                f"{k}={v}" for k, v in self._cookies.items())
        # Task 41 merge: the wired server (Task 33) accepts keys ONLY as
        # Authorization: Bearer <redacted> and ONLY on table routes -- sending
        # it elsewhere earns 403 api_key_not_allowed_here, so scope it.
        if self.api_key and path.startswith("/api/v1/tables"):
            headers["Authorization"] = f"Bearer {self.api_key}"
        if self._csrf_token:
            headers["X-CSRF-Token"] = self._csrf_token
        if extra:
            headers.update(extra)
        return headers

    def _store_cookies(self, headers):
        for raw in headers.get_all("Set-Cookie") or []:
            first, _, attrs = raw.partition(";")
            name, _, value = first.partition("=")
            name, value = name.strip(), value.strip()
            if not name:
                continue
            expired = not value or "max-age=0" in attrs.lower().replace(" ", "")
            if expired:
                self._cookies.pop(name, None)
            else:
                self._cookies[name] = value

    def _open(self, request, timeout=None):
        try:
            response = self._opener.open(
                request, timeout=self.timeout if timeout is None else timeout)
        except urllib.error.HTTPError as exc:
            self._store_cookies(exc.headers)
            return exc  # HTTPError is also a readable response
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise NetworkError(
                f"GharBase server tak nahi pahunch paye / cannot reach "
                f"{self.base_url}: {exc}") from exc
        self._store_cookies(response.headers)
        return response

    @staticmethod
    def _retry_after(headers):
        raw = headers.get("Retry-After")
        try:
            return int(raw) if raw is not None else None
        except ValueError:
            return None

    def _capture_auth(self, data):
        if isinstance(data, dict):
            if data.get("csrf_token"):
                self._csrf_token = data["csrf_token"]
            if isinstance(data.get("user"), dict):
                self.user = data["user"]

    def _ensure_csrf(self):
        """Mutations need X-CSRF-Token. After session_token= resume we
        may not have it yet; /auth/me returns it. No-op when known or
        when clearly logged out (server will answer 401)."""
        if self._csrf_token or not self._cookies:
            return
        try:
            self.me()
        except GharBaseError:
            pass  # let the real request surface the real error

    def _request_json(self, method, path, *, body=None, params=None,
                      mutating=None):
        if mutating is None:
            mutating = method in ("POST", "PATCH", "PUT", "DELETE") \
                and path not in ("/api/v1/auth/login",
                                 "/api/v1/auth/login/mfa",
                                 "/api/v1/setup")
        if mutating:
            self._ensure_csrf()
        url = self.base_url + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        data, headers = None, self._headers(path=path)
        if body is not None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"
        request = urllib.request.Request(url, data=data, headers=headers,
                                         method=method)
        response = self._open(request)
        status = response.getcode()
        raw = response.read()
        response.close()
        if not raw:
            if 200 <= status < 300:
                return None
            raise error_from_envelope(status, {},
                                      retry_after=self._retry_after(response.headers))
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            if status >= 400:
                raise error_from_envelope(
                    status, {}, retry_after=self._retry_after(response.headers)) from exc
            raise ProtocolError(
                f"Server ne JSON envelope nahi bheja (HTTP {status})",
                status=status) from exc
        if not isinstance(payload, dict) or "ok" not in payload:
            raise ProtocolError(
                "Response GharBase envelope {ok, data|error} nahi hai",
                status=status)
        if payload["ok"] is True:
            if status >= 400:
                raise ProtocolError(
                    f"Envelope ok=true lekin HTTP {status}", status=status)
            self._capture_auth(payload.get("data"))
            return payload.get("data")
        raise error_from_envelope(status, payload.get("error"),
                                  retry_after=self._retry_after(response.headers))

    # -- auth ----------------------------------------------------------

    def health(self) -> dict:
        """Public health: bare liveness {status, service} (detail is
        admin-only); use setup_status() for needs_setup."""
        return self._request_json("GET", "/api/v1/health")

    def setup_status(self) -> dict:
        """``{"needs_setup": bool}`` — first admin bana hai ya nahi."""
        return self._request_json("GET", "/api/v1/setup/status")

    def setup(self, email: str, password: str, setup_token: str) -> dict:
        """Create the first admin (one-time token printed by the server
        console at first start). Logs the new admin in; returns user."""
        data = self._request_json(
            "POST", "/api/v1/setup",
            body={"email": email, "password": password,
                  "setup_token": setup_token})
        return data.get("user", data) if isinstance(data, dict) else data

    def _clear_auth_state(self):
        self._cookies.clear()
        self._csrf_token = None
        self.user = None

    @staticmethod
    def _check_mfa_code(code) -> str:
        if isinstance(code, bool):
            raise ValidationError("MFA code khali nahi ho sakta / MFA code is required")
        if isinstance(code, int):
            code = f"{code:06d}"
        if not isinstance(code, str) or not code.strip():
            raise ValidationError("MFA code khali nahi ho sakta / MFA code is required")
        return code.strip()

    def login(self, email: str, password: str, *,
              mfa_code=None, mfa_code_provider=None) -> dict:
        """Log in; stores the session cookie. Returns the user dict.

        MFA accounts (Task 92): the password step alone mints NO
        session. Without a code this raises ``MfaRequiredError``
        (``.challenge_token``, ``.expires_at``; local auth state is
        cleared so no stale session can be mistaken for this login)
        and the caller finishes with ``complete_mfa_login()``.
        Or pass ``mfa_code=`` (TOTP/recovery code, used only if the
        server asks) or ``mfa_code_provider=`` — a callable receiving
        ``{"challenge_token", "expires_at", "message_hi",
        "message_hinglish"}`` and returning the code (returning
        None/"" re-raises ``MfaRequiredError`` with the same
        challenge). There is no bypass: a session exists only after
        the server accepts the second step. Audit3 L2: any login
        attempt first drops local auth state, so a failed
        account-switch login cannot leave the old session answering
        ``me()`` as the old user.
        """
        if mfa_code is not None and mfa_code_provider is not None:
            raise ValidationError(
                "mfa_code ya mfa_code_provider, dono nahi / pass one")
        if mfa_code is not None:
            mfa_code = self._check_mfa_code(mfa_code)
        if mfa_code_provider is not None and not callable(mfa_code_provider):
            raise ValidationError("mfa_code_provider callable hona chahiye")
        self._clear_auth_state()
        data = self._request_json(
            "POST", "/api/v1/auth/login",
            body={"email": email, "password": password})
        if isinstance(data, dict) and data.get("mfa_required"):
            challenge = data.get("challenge_token")
            if not isinstance(challenge, str) or not challenge:
                raise ProtocolError(
                    "Server ne mfa_required bheja par challenge_token nahi",
                    status=200)
            # No session was minted; drop any stale local auth so it
            # cannot be mistaken for this pending login.
            self._clear_auth_state()
            required = MfaRequiredError(
                data.get("message_hi") or data.get("message_hinglish")
                or "Password sahi hai. Ab authenticator app ka code dalo.",
                challenge_token=challenge,
                expires_at=data.get("expires_at"),
                message_hi=data.get("message_hi"),
                message_hinglish=data.get("message_hinglish"),
                message_en="Password accepted; MFA code required.")
            code = mfa_code
            if code is None and mfa_code_provider is not None:
                code = mfa_code_provider({
                    "challenge_token": challenge,
                    "expires_at": data.get("expires_at"),
                    "message_hi": data.get("message_hi"),
                    "message_hinglish": data.get("message_hinglish"),
                })
                if code is None or (isinstance(code, str)
                                    and not code.strip()):
                    raise required
                code = self._check_mfa_code(code)
            if code is None:
                raise required
            return self.complete_mfa_login(challenge, code)
        return data.get("user", data) if isinstance(data, dict) else data

    def complete_mfa_login(self, challenge_token: str, code) -> dict:
        """Second login step (Task 92): challenge + TOTP/recovery
        code -> session. Returns the user dict and stores the
        session cookie/CSRF. Wrong/expired/burned challenge raises
        ``AuthError`` (code ``mfa_invalid``); no session is minted
        and local auth state stays cleared. The challenge is
        short-lived and attempt-capped server-side — after it dies,
        start again from ``login()``."""
        if not isinstance(challenge_token, str) \
                or not challenge_token.strip():
            raise ValidationError(
                "challenge_token khali nahi ho sakta / challenge_token is required")
        code = self._check_mfa_code(code)
        self._clear_auth_state()
        data = self._request_json(
            "POST", "/api/v1/auth/login/mfa",
            body={"challenge_token": challenge_token.strip(),
                  "code": code})
        return data.get("user", data) if isinstance(data, dict) else data

    # Short alias, same second step.
    login_mfa = complete_mfa_login

    def logout(self) -> None:
        """Log out server-side and drop local cookies/CSRF (always)."""
        try:
            self._request_json("POST", "/api/v1/auth/logout", body={})
        finally:
            self._cookies.clear()
            self._csrf_token = None
            self.user = None

    def me(self) -> dict:
        """Current logged-in user dict; raises AuthError if not logged
        in. Also refreshes the stored CSRF token."""
        data = self._request_json("GET", "/api/v1/auth/me")
        return data.get("user", data) if isinstance(data, dict) else data

    # -- table admin ---------------------------------------------------

    def list_tables(self) -> list:
        """Names of tables this user may read."""
        data = self._request_json("GET", "/api/v1/tables")
        return data.get("tables", []) if isinstance(data, dict) else data

    def create_table(self, name: str, columns: list) -> dict:
        """Create a table (admin). ``columns`` is a list of dicts like
        ``{"name": "balance", "type": "int", "required": True}``;
        server column types: text/int/real/bool/datetime/json.
        Returns the table description."""
        _check_table(name)
        data = self._request_json(
            "POST", "/api/v1/tables",
            body={"name": name, "columns": columns})
        return data.get("table", data) if isinstance(data, dict) else data

    def describe_table(self, name: str) -> dict:
        _check_table(name)
        data = self._request_json("GET", f"/api/v1/tables/{name}")
        return data.get("table", data) if isinstance(data, dict) else data

    def set_table_permissions(self, name: str, *, read_rule=None,
                              write_rule=None, owner_only=None) -> dict:
        """Admin: open/close a table. Rules: "admin"/"member"/"public"."""
        _check_table(name)
        body = {k: v for k, v in (("read_rule", read_rule),
                                  ("write_rule", write_rule),
                                  ("owner_only", owner_only))
                if v is not None}
        data = self._request_json(
            "PATCH", f"/api/v1/tables/{name}/permissions", body=body)
        return data.get("table", data) if isinstance(data, dict) else data

    # -- table CRUD ----------------------------------------------------

    def list_rows(self, table: str, *,
                  filters: Optional[Iterable[Tuple[str, str, Any]]] = None,
                  sort: Optional[str] = None,
                  limit: Optional[int] = 50,
                  offset: int = 0,
                  cursor: Optional[str] = None) -> dict:
        """One page: ``{"rows", "limit", "offset", "total", "next_cursor"}``.

        Deep paging: pass the previous page's ``next_cursor`` as
        ``cursor`` (keyset seek, same cost at any depth) instead of a
        large ``offset``. Offset still works for shallow pages.

        ``filters`` is a list of ``(column, operator, value)`` with
        operators eq/ne/gt/gte/lt/lte/contains/search/search_hi/in/is_null
        (search = every term must appear exactly, Task 60; search_hi =
        Hindi-samajhkar khoj — synonyms/nukta-fold/Hinglish, Task 111;
        exact search/contains keep nukta distinctions). Each filter
        travels as ``filter=column:op:<JSON value>`` (the server's real
        format, Task 35) so values keep their types: int stays int,
        Hindi text stays text, ``in`` takes a list, ``is_null`` a bool.
        """
        _check_table(table)
        _check_pagination(limit, offset)
        if cursor is not None and offset:
            raise ValidationError("offset ya cursor, dono nahi / pass either offset or cursor")
        params: List[Tuple[str, str]] = [("offset", str(offset))]
        if cursor is not None:
            params.append(("cursor", str(cursor)))
        if limit is not None:
            params.append(("limit", str(limit)))
        if sort:
            params.append(("sort", sort))
        for item in filters or []:
            try:
                column, op, value = item
            except (TypeError, ValueError) as exc:
                raise ValidationError(
                    f"Filter (column, operator, value) hona chahiye: {item!r}") from exc
            if op not in _FILTER_OPS:
                raise ValidationError(
                    f"Unknown filter operator {op!r}; allowed: {sorted(_FILTER_OPS)}")
            params.append(("filter", "{}:{}:{}".format(
                column, op,
                json.dumps(value, ensure_ascii=False))))
        return self._request_json(
            "GET", f"/api/v1/tables/{table}/rows", params=params)

    def iter_rows(self, table: str, *, page_size: int = 100,
                  **kwargs) -> Iterator[dict]:
        """Yield every matching row, paging automatically (keyset cursor
        when the server provides one, offset fallback for old servers)."""
        offset = kwargs.pop("offset", 0)
        cursor = kwargs.pop("cursor", None)
        while True:
            page = self.list_rows(table, limit=page_size, offset=offset,
                                  cursor=cursor, **kwargs)
            rows = page.get("rows", []) if isinstance(page, dict) else []
            yield from rows
            if not rows:
                return
            cursor = page.get("next_cursor") if isinstance(page, dict) else None
            if cursor:
                offset = 0
                continue
            if isinstance(page, dict) and "next_cursor" in page:
                return  # server says: no more pages
            offset += len(rows)
            total = page.get("total") if isinstance(page, dict) else None
            if (total is not None and offset >= total) \
                    or len(rows) < page_size:
                return

    def get_row(self, table: str, row_id) -> dict:
        _check_table(table)
        data = self._request_json(
            "GET", f"/api/v1/tables/{table}/rows/{_check_id(row_id, 'row id')}")
        return data.get("row", data) if isinstance(data, dict) else data

    def insert_row(self, table: str, values: dict) -> dict:
        _check_table(table)
        if not isinstance(values, dict):
            raise ValidationError("values ek dict hona chahiye")
        data = self._request_json(
            "POST", f"/api/v1/tables/{table}/rows", body=values)
        return data.get("row", data) if isinstance(data, dict) else data

    def update_row(self, table: str, row_id, values: dict) -> dict:
        _check_table(table)
        if not isinstance(values, dict) or not values:
            raise ValidationError("values non-empty dict hona chahiye")
        data = self._request_json(
            "PATCH", f"/api/v1/tables/{table}/rows/{_check_id(row_id, 'row id')}",
            body=values)
        return data.get("row", data) if isinstance(data, dict) else data

    def delete_row(self, table: str, row_id) -> dict:
        _check_table(table)
        return self._request_json(
            "DELETE", f"/api/v1/tables/{table}/rows/{_check_id(row_id, 'row id')}")


    # -- reference options / Hindi search / CSV (Tasks 110/111/95/103) --

    def reference_options(self, table: str, column: str, *,
                          query: Optional[str] = None, limit: int = 100,
                          selected: Optional[int] = None) -> dict:
        """Picker options for a ``reference`` column (Task 110/116):
        ``{"options": [{"id", "label"}], "total", "truncated", ...}``
        — only rows visible to you under the target table's rules;
        hidden columns are never searched or shown. ``query`` is a
        literal substring over the visible label/id; ``selected``
        pins the current value first only if it is visible too.
        API keys need read scope on this table (and, server-side,
        the target table)."""
        _check_table(table)
        if not isinstance(column, str) or not _TABLE_RE.match(column):
            raise ValidationError(f"Invalid column name {column!r}")
        if isinstance(limit, bool) or not isinstance(limit, int) \
                or not 1 <= limit <= 500:
            raise ValidationError("limit 1..500 ka int ho")
        if selected is not None and (isinstance(selected, bool)
                                     or not isinstance(selected, int)
                                     or selected < 1):
            raise ValidationError("selected positive int ho")
        params: List[Tuple[str, str]] = [("limit", str(limit))]
        if query:
            params.append(("q", str(query)))
        if selected is not None:
            params.append(("selected", str(selected)))
        return self._request_json(
            "GET", f"/api/v1/tables/{table}/reference-options/{column}",
            params=params)

    def search_hi(self, table: str, column: str, term: str, **kwargs) -> dict:
        """Hindi-samajhkar khoj (Task 111): forgiving search where
        किताब also finds पुस्तक/kitab/book and क़िला/किला fold
        together — only in this mode; exact ``search``/``contains``
        keep nukta distinctions. Extra kwargs go to ``list_rows``
        (sort/limit/offset/cursor); combine with more filters via
        ``filters=[(column, "search_hi", term), ...]`` directly."""
        if not isinstance(term, str) or not term.strip():
            raise ValidationError("search_hi ko asal shabd chahiye / term is required")
        filters = [(column, "search_hi", term)] + list(kwargs.pop("filters", []) or [])
        return self.list_rows(table, filters=filters, **kwargs)

    def preview_csv_import(self, table: str, file_id: str, *,
                           mapping: Optional[dict] = None) -> dict:
        """CSV import dry-run (Task 95): the .csv must already be in
        your upload jail (``upload_file`` first). Returns the plan
        ``{"headers", "mapping", "total_rows", "valid_count",
        "errors", "error_count", "warnings", "sample", ...}`` —
        nothing is written. ``mapping`` maps CSV header -> column
        name (or None to ignore); omitted = exact-name suggestions."""
        _check_table(table)
        body: Dict[str, Any] = {"file_id": file_id}
        if mapping is not None:
            body["mapping"] = mapping
        data = self._request_json(
            "POST", f"/api/v1/tables/{table}/import/preview", body=body)
        return data.get("import", data) if isinstance(data, dict) else data

    def import_csv(self, table: str, file_id: str, *,
                   mapping: Optional[dict] = None,
                   mode: str = "all_or_nothing") -> dict:
        """Import a jailed .csv (Task 95). ``mode="all_or_nothing"``
        (default: any row error imports nothing) or ``"skip_errors"``.
        Rows belong to you; hidden columns cannot be imported.
        Returns the plan plus ``imported`` / ``imported_ids``."""
        _check_table(table)
        if mode not in ("all_or_nothing", "skip_errors"):
            raise ValidationError(
                "mode all_or_nothing ya skip_errors ho")
        body: Dict[str, Any] = {"file_id": file_id, "mode": mode}
        if mapping is not None:
            body["mapping"] = mapping
        data = self._request_json(
            "POST", f"/api/v1/tables/{table}/import", body=body)
        return data.get("import", data) if isinstance(data, dict) else data

    def import_csv_file(self, table: str, source, *,
                        filename: Optional[str] = None,
                        mapping: Optional[dict] = None,
                        mode: str = "all_or_nothing",
                        preview_only: bool = False) -> dict:
        """Upload + import in one call: ``source`` is a path, bytes
        or binary file object (see ``upload_file``; filename must
        end .csv). ``preview_only=True`` uploads and dry-runs only.
        The uploaded file stays in your jail afterwards."""
        record = self.upload_file(
            source, filename=filename or "import.csv")
        if preview_only:
            return self.preview_csv_import(table, record["id"],
                                           mapping=mapping)
        return self.import_csv(table, record["id"], mapping=mapping,
                               mode=mode)

    def export_csv(self, table: str) -> dict:
        """Formula-safe CSV export (Task 103). Returns
        ``{"body": bytes, "text": str, "filename", "exported_rows",
        "total_rows", "truncated"}`` — truncation (10,000-row /
        16 MiB caps) is reported, never silent. Hidden columns are
        never exported to members; owner-only rules apply."""
        _check_table(table)
        path = f"/api/v1/tables/{table}/export.csv"
        request = urllib.request.Request(
            self.base_url + path, headers=self._headers(path=path),
            method="GET")
        response = self._open(request)
        status, raw = response.getcode(), response.read()
        headers = response.headers
        response.close()
        if status >= 400:
            try:
                payload = json.loads(raw.decode("utf-8"))
                error = payload.get("error") if isinstance(payload, dict) else {}
            except (UnicodeDecodeError, json.JSONDecodeError):
                error = {}
            raise error_from_envelope(
                status, error, retry_after=self._retry_after(headers))
        def _int_header(name):
            try:
                return int(headers.get(name))
            except (TypeError, ValueError):
                return None
        disposition = headers.get("Content-Disposition") or ""
        match = re.search(r'filename="([^"]+)"', disposition)
        return {
            "body": raw,
            "text": raw.decode("utf-8-sig", errors="replace"),
            "filename": match.group(1) if match else f"{table}.csv",
            "exported_rows": _int_header("X-GharBase-Exported-Rows"),
            "total_rows": _int_header("X-GharBase-Total-Rows"),
            "truncated": (headers.get("X-GharBase-Truncated") or "")
            .lower() == "true",
        }

    # -- webhooks admin (Task 117; admin session only) -----------------

    def list_webhooks(self) -> dict:
        """``{"webhooks": [...], "counts": {...}}`` — secrets and
        payloads are never listed. Admin session only; API keys
        cannot manage webhooks."""
        return self._request_json("GET", "/api/v1/webhooks")

    def create_webhook(self, name: str, url: str, *,
                       events: Optional[list] = None,
                       tables: Optional[list] = None,
                       fields: Optional[list] = None) -> dict:
        """Create a webhook endpoint (admin). ``url`` must be public
        HTTPS (SSRF rules server-side). Returns ``{"webhook",
        "signing_secret", "warning_*"}`` — the secret is shown
        exactly once; copy it now, never log it. Payloads carry
        only ``id`` + configured ``fields``; hidden columns never
        leave, even if configured."""
        body: Dict[str, Any] = {"name": name, "url": url}
        for key, value in (("events", events), ("tables", tables),
                           ("fields", fields)):
            if value is not None:
                body[key] = value
        return self._request_json("POST", "/api/v1/webhooks", body=body)

    def get_webhook(self, webhook_id) -> dict:
        """``{"webhook", "deliveries"}`` for one endpoint (admin)."""
        return self._request_json(
            "GET", f"/api/v1/webhooks/{_check_id(webhook_id, 'webhook id')}")

    def update_webhook(self, webhook_id, **changes) -> dict:
        """Patch name/url/events/tables/fields/enabled (admin).
        Unknown keys are refused client-side. Returns the endpoint."""
        allowed = {"name", "url", "events", "tables", "fields", "enabled"}
        unknown = set(changes) - allowed
        if unknown or not changes:
            raise ValidationError(
                f"update_webhook keys {sorted(allowed)} mein se hon; "
                f"galat: {sorted(unknown)}")
        data = self._request_json(
            "PATCH", f"/api/v1/webhooks/{_check_id(webhook_id, 'webhook id')}",
            body=changes)
        return data.get("webhook", data) if isinstance(data, dict) else data

    def delete_webhook(self, webhook_id) -> dict:
        return self._request_json(
            "DELETE",
            f"/api/v1/webhooks/{_check_id(webhook_id, 'webhook id')}")

    def rotate_webhook_secret(self, webhook_id) -> dict:
        """New signing secret, shown once; the old one stops
        immediately. Returns ``{"webhook", "signing_secret", ...}``."""
        return self._request_json(
            "POST",
            f"/api/v1/webhooks/{_check_id(webhook_id, 'webhook id')}"
            "/rotate-secret", body={})

    def test_webhook(self, webhook_id) -> dict:
        """Enqueue a test delivery and make one bounded attempt now;
        returns ``{"delivery": {...}}`` (failures stay queued)."""
        return self._request_json(
            "POST",
            f"/api/v1/webhooks/{_check_id(webhook_id, 'webhook id')}/test",
            body={})

    # -- files ---------------------------------------------------------

    # Server extension allowlist (storage.py); checked client-side so
    # the error is clear before uploading bytes.
    _ALLOWED_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf",
                     ".txt", ".csv", ".md", ".zip", ".docx", ".xlsx"}

    def upload_file(self, source: Union[str, os.PathLike, bytes, BinaryIO],
                    *, filename: Optional[str] = None) -> dict:
        """Upload one file; returns the file record ``{id, ...}``.

        ``source`` may be a path, raw bytes, or a binary file object.
        Wire format (server contract, Task 35): raw bytes as the body
        of ``POST /api/v1/files?filename=<name>`` — NOT multipart.
        The server re-checks extension + magic bytes and quotas; the
        filename extension must be in the allowlist (png/jpg/gif/webp/
        pdf/txt/csv/md/zip/docx/xlsx), so bytes need ``filename=``.
        """
        if isinstance(source, (str, os.PathLike)):
            path = os.fspath(source)
            filename = filename or os.path.basename(path)
            with open(path, "rb") as handle:
                content = handle.read()
        elif isinstance(source, (bytes, bytearray)):
            content = bytes(source)
        elif hasattr(source, "read"):
            content = source.read()
            filename = filename or os.path.basename(
                getattr(source, "name", "") or "")
        else:
            raise ValidationError(
                "source path, bytes ya binary file object hona chahiye")
        safe_name = re.sub(r'[\r\n"\\/]', "_", filename or "").strip()
        ext = os.path.splitext(safe_name)[1].lower()
        if ext not in self._ALLOWED_EXTS:
            raise ValidationError(
                f"filename extension {ext or '(none)'!r} allowed nahi hai; "
                f"chalega: {sorted(self._ALLOWED_EXTS)} — "
                "bytes upload me filename='note.txt' jaisa naam do")
        self._ensure_csrf()
        url = self.base_url + "/api/v1/files?" + urllib.parse.urlencode(
            {"filename": safe_name})
        headers = self._headers(
            {"Content-Type": "application/octet-stream"})
        request = urllib.request.Request(
            url, data=content, headers=headers, method="POST")
        response = self._open(request)
        status, raw = response.getcode(), response.read()
        response.close()
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            if status >= 400:
                raise error_from_envelope(status, {}) from exc
            raise ProtocolError(
                "Upload response JSON envelope nahi hai", status=status) from exc
        if isinstance(payload, dict) and payload.get("ok") is True:
            data = payload.get("data") or {}
            return data.get("file", data) if isinstance(data, dict) else data
        raise error_from_envelope(
            status, payload.get("error") if isinstance(payload, dict) else {},
            retry_after=self._retry_after(response.headers))

    def list_files(self, *, limit: Optional[int] = 50, offset: int = 0) -> dict:
        """``{"files": [...], "limit", "offset", "total"}``.

        Server gap (Task 35): the server returns only ``files`` — no
        total. ``limit``/``offset`` echo the request; ``total`` is
        None until the server sends it (never faked).
        """
        _check_pagination(limit, offset)
        params = [("offset", str(offset))]
        if limit is not None:
            params.append(("limit", str(limit)))
        data = self._request_json("GET", "/api/v1/files", params=params)
        if isinstance(data, dict):
            data.setdefault("limit", limit)
            data.setdefault("offset", offset)
            data.setdefault("total", None)
        return data

    def download_file(self, file_id) -> bytes:
        """Raw bytes of one file (not an envelope response)."""
        path = f"/api/v1/files/{_check_id(file_id, 'file id')}"
        request = urllib.request.Request(
            self.base_url + path, headers=self._headers(), method="GET")
        response = self._open(request)
        status = response.getcode()
        raw = response.read()
        response.close()
        if status >= 400:
            try:
                payload = json.loads(raw.decode("utf-8"))
                error = payload.get("error") if isinstance(payload, dict) else {}
            except (UnicodeDecodeError, json.JSONDecodeError):
                error = {}
            raise error_from_envelope(
                status, error, retry_after=self._retry_after(response.headers))
        return raw

    def download_to(self, file_id, dest: Union[str, os.PathLike]) -> str:
        """Download into ``dest`` path; returns the path written."""
        content = self.download_file(file_id)
        with open(dest, "wb") as handle:
            handle.write(content)
        return os.fspath(dest)

    def delete_file(self, file_id) -> dict:
        """Delete one of my files; returns ``{"deleted": True, "id"}``."""
        return self._request_json(
            "DELETE", f"/api/v1/files/{_check_id(file_id, 'file id')}")

    # -- realtime (SSE) ------------------------------------------------

    def subscribe(self, table: Optional[str] = None, *,
                  timeout: Optional[float] = None) -> Iterator[Event]:
        """Yield realtime :class:`Event`s from
        ``GET /api/v1/events?table=<table>`` (server contract, Task 35;
        table is required — the server has no all-tables stream).

        Events are ``row.created`` / ``row.updated`` / ``row.deleted``
        with ``data = {"table": ..., "row": {...}}``. Heartbeat comment
        frames are skipped. Closing the generator (``break`` +
        ``gen.close()``) closes the connection. Default
        ``timeout=None``: the stream is long-lived.
        """
        if table is None:
            raise ValidationError(
                "subscribe ko table ka naam chahiye / table is required")
        _check_table(table)
        url = self.base_url + "/api/v1/events?" + urllib.parse.urlencode(
            {"table": table})
        headers = self._headers({"Accept": "text/event-stream"})
        request = urllib.request.Request(url, headers=headers, method="GET")
        response = self._open(request, timeout=timeout)
        status = response.getcode()
        if status >= 400:
            raw = response.read()
            response.close()
            try:
                payload = json.loads(raw.decode("utf-8"))
                error = payload.get("error") if isinstance(payload, dict) else {}
            except (UnicodeDecodeError, json.JSONDecodeError):
                error = {}
            raise error_from_envelope(
                status, error, retry_after=self._retry_after(response.headers))
        try:
            yield from _parse_sse(response)
        finally:
            response.close()

    @property
    def session_token(self) -> Optional[str]:
        """Current session token (for resume via ``session_token=``),
        or None when logged out. Treat it like a password."""
        return self._cookies.get(self.session_cookie) or \
            self._cookies.get("__Host-" + self.session_cookie)

    def __repr__(self):
        return f"GharBaseClient({self.base_url!r})"


def _parse_sse(lines: Iterable[bytes]) -> Iterator[Event]:
    """Parse an SSE byte-line stream (spec: fields, comments, multi-line
    ``data:``, blank line dispatches)."""
    event_name, data_lines, event_id, retry = "message", [], None, None
    for raw in lines:
        line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
        if line == "":
            if data_lines or event_name != "message":
                text = "\n".join(data_lines)
                try:
                    data: Any = json.loads(text) if text else None
                except json.JSONDecodeError:
                    data = text
                yield Event(event=event_name, data=data,
                            id=event_id, retry=retry)
            event_name, data_lines, retry = "message", [], None
            continue
        if line.startswith(":"):
            continue  # heartbeat comment
        field, _, value = line.partition(":")
        if value.startswith(" "):
            value = value[1:]
        if field == "data":
            data_lines.append(value)
        elif field == "event":
            event_name = value or "message"
        elif field == "id" and "\x00" not in value:
            event_id = value
        elif field == "retry" and value.isdigit():
            retry = int(value)
    # Trailing event without final blank line is dropped per SSE spec.


__all__ = ["GharBaseClient", "Event", "__version__", "GharBaseError"]
