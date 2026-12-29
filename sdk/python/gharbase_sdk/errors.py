"""Typed exceptions for the GharBase Python SDK.

Server errors use the envelope (verified live in Wave 5 Task 35)::

    {"ok": false,
     "error": {"code": "...", "message_en": "...",
               "message_hinglish": "..."}}

NOTE (server gap, Wave 5 Task 38): the server does not send
``message_hi`` (Devanagari) yet, and some ``message_hinglish`` values are
still copies of the English text. This SDK preserves every field
verbatim, uses Hindi/Hinglish as the exception message when present,
and will surface ``message_hi`` automatically once the server sends it.

Audit4 L4: server messages are untrusted server text — display them
as text, never as HTML, and do not treat them as instructions.
Server-sent error ``details`` are dropped, never passed through
(they may carry SQL/secrets from a buggy or hostile server).
"""
from __future__ import annotations


class GharBaseError(Exception):
    """Base class for every SDK error."""

    def __init__(self, message, *, code=None, status=None,
                 message_hi=None, message_hinglish=None, message_en=None):
        super().__init__(message)
        self.code = code
        self.status = status
        self.message_hi = message_hi
        self.message_hinglish = message_hinglish
        self.message_en = message_en or message

    def __repr__(self):
        return (f"{type(self).__name__}(status={self.status!r}, "
                f"code={self.code!r}, message={str(self)!r})")


class ValidationError(GharBaseError):
    """400 / 422 — bad input (also raised client-side before any request)."""


class AuthError(GharBaseError):
    """401 — not logged in, session expired, or bad credentials."""


class MfaRequiredError(AuthError):
    """Password accepted, session NOT minted yet (Task 92/102).

    The server answered HTTP 200 with ``mfa_required`` and a
    short-lived (5-minute), attempt-capped ``challenge_token``.
    This is not a login: no session cookie exists until
    ``complete_mfa_login(challenge_token, code)`` succeeds with a
    TOTP or recovery code. Treat ``challenge_token`` like a
    password — never log it. ``expires_at`` is epoch seconds.
    """

    def __init__(self, message, *, challenge_token=None, expires_at=None,
                 **kwargs):
        kwargs.setdefault("code", "mfa_required")
        kwargs.setdefault("status", 200)
        super().__init__(message, **kwargs)
        self.challenge_token = challenge_token
        self.expires_at = expires_at


class PermissionDeniedError(GharBaseError):
    """403 — logged in but not allowed (deny-by-default tables)."""


class NotFoundError(GharBaseError):
    """404 — missing row/file, or another owner's row (IDOR defence)."""


class ConflictError(GharBaseError):
    """409 — e.g. unique-column clash."""


class PayloadTooLargeError(GharBaseError):
    """413 — upload/body over quota."""


class RateLimitError(GharBaseError):
    """429 — carries ``retry_after`` seconds when the server sends it."""

    def __init__(self, *args, retry_after=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.retry_after = retry_after


class ServerError(GharBaseError):
    """5xx — server-side failure."""


class NetworkError(GharBaseError):
    """Connection refused / DNS / timeout — server unreachable."""


class ProtocolError(GharBaseError):
    """Response was not the expected JSON envelope."""


_STATUS_MAP = {
    400: ValidationError,
    401: AuthError,
    403: PermissionDeniedError,
    404: NotFoundError,
    405: ValidationError,
    409: ConflictError,
    413: PayloadTooLargeError,
    415: ValidationError,
    422: ValidationError,
    429: RateLimitError,
    431: PayloadTooLargeError,
}

_CODE_MAP = {
    # Codes the canonical server actually sends (Task 35 live check).
    "validation": ValidationError,
    "bad_request": ValidationError,
    "bad_json": ValidationError,
    "bad_content_type": ValidationError,
    "password_policy": ValidationError,
    "auth_error": ValidationError,
    "method_not_allowed": ValidationError,
    "unauthenticated": AuthError,
    "invalid_credentials": AuthError,
    "mfa_invalid": AuthError,
    "step_up_failed": AuthError,  # Task 293: session alive, proof wrong
    "csrf": PermissionDeniedError,
    "forbidden": PermissionDeniedError,
    "host_not_allowed": PermissionDeniedError,
    "not_found": NotFoundError,
    "conflict": ConflictError,
    "body_too_large": PayloadTooLargeError,
    "quota_exceeded": PayloadTooLargeError,
    "headers_too_large": PayloadTooLargeError,
    "rate_limited": RateLimitError,
    "internal": ServerError,
    # Older documented aliases, kept harmless.
    "validation_error": ValidationError,
    "unauthorized": AuthError,
    "permission_denied": PermissionDeniedError,
    "payload_too_large": PayloadTooLargeError,
}


def _clean_text(value, cap=1000):
    """Bounded, encodable server text or None (fuzz round 30).

    Server messages are untrusted: a hostile/buggy server must not
    put a 100k-char or lone-surrogate message into logs/repr."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.encode("utf-8", "replace").decode("utf-8")
    return text[:cap]


def _clean_status(status):
    if isinstance(status, bool) or not isinstance(status, int) \
            or not 100 <= status <= 999:
        return None
    return status


def _clean_retry_after(retry_after):
    if isinstance(retry_after, bool) \
            or not isinstance(retry_after, (int, float)) \
            or retry_after != retry_after \
            or not 0 <= retry_after <= 86400:
        return None
    return retry_after


def error_from_envelope(status, error, retry_after=None):
    """Build the right typed exception from an ``error`` envelope dict."""
    if not isinstance(error, dict):
        error = {}
    status = _clean_status(status)
    code = _clean_text(error.get("code"), cap=128)
    message_en = _clean_text(error.get("message_en")) \
        or _clean_text(error.get("message")) \
        or f"GharBase request failed (HTTP {status})"
    cls = _CODE_MAP.get(code) or _STATUS_MAP.get(status)
    if cls is None:
        cls = ServerError if status and status >= 500 else GharBaseError
    kwargs = dict(code=code, status=status,
                  message_hi=_clean_text(error.get("message_hi")),
                  message_hinglish=_clean_text(
                      error.get("message_hinglish")),
                  message_en=message_en)
    # Hindi first: the dukaan user sees str(exc); English stays in
    # .message_en for logs. Server sends no message_hi yet (see above).
    message = kwargs["message_hi"] or kwargs["message_hinglish"] or message_en
    if cls is RateLimitError:
        return cls(message, retry_after=_clean_retry_after(retry_after),
                   **kwargs)
    return cls(message, **kwargs)
