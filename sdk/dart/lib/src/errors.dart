/// Typed errors for the GharBase Dart SDK.
///
/// Server error envelope (Python/JS SDKs se verified contract):
/// `{"ok": false, "error": {"code": "...", "message_hi": "...",
/// "message_hinglish": "...", "message_en": "..."}}`
/// Hindi message pehle dikhta hai; English [messageEn] mein rehta hai.
library;

class GharBaseError implements Exception {
  GharBaseError(
    this.message, {
    this.code,
    this.status,
    this.messageHi,
    this.messageHinglish,
    String? messageEn,
  }) : messageEn = messageEn ?? message;

  final String message;
  final String? code;
  final int? status;
  final String? messageHi;
  final String? messageHinglish;
  final String messageEn;

  @override
  String toString() =>
      '$runtimeType(status=$status, code=$code, message=$message)';
}

/// 400 / 422 — galat input (client-side validation bhi yahi deta hai).
class ValidationError extends GharBaseError {
  ValidationError(super.message,
      {super.code, super.status, super.messageHi, super.messageHinglish,
      super.messageEn});
}

/// 401 — login nahi hai, session khatm, ya galat credentials.
class AuthError extends GharBaseError {
  AuthError(super.message,
      {super.code, super.status, super.messageHi, super.messageHinglish,
      super.messageEn});
}

/// Password sahi, session abhi NAHI bana (Task 92/102).
///
/// Server HTTP 200 par `mfa_required` + short-lived, attempt-capped
/// [challengeToken] deta hai. Ye login nahi hai: session tabhi banega
/// jab `completeMfaLogin(challengeToken, code)` TOTP/recovery code se
/// pass ho. [challengeToken] ko password jaisa rakho — log kabhi mat
/// karo. [expiresAt] epoch seconds hai.
class MfaRequiredError extends AuthError {
  MfaRequiredError(
    super.message, {
    required this.challengeToken,
    this.expiresAt,
    super.messageHi,
    super.messageHinglish,
    super.messageEn,
  }) : super(code: 'mfa_required', status: 200);

  final String challengeToken;
  final num? expiresAt;

  // Audit4 L3: challenge token kabhi toString/log mein na aaye.
  @override
  String toString() =>
      'MfaRequiredError(status=$status, code=$code, '
      'message=$message, challengeToken=[redacted])';
}

/// 403 — login hai par ijazat nahi (deny-by-default tables).
class PermissionDeniedError extends GharBaseError {
  PermissionDeniedError(super.message,
      {super.code, super.status, super.messageHi, super.messageHinglish,
      super.messageEn});
}

/// 404 — row/file nahi hai, ya dusre owner ki hai (IDOR defence).
class NotFoundError extends GharBaseError {
  NotFoundError(super.message,
      {super.code, super.status, super.messageHi, super.messageHinglish,
      super.messageEn});
}

/// 409 — jaise unique-column takraav.
class ConflictError extends GharBaseError {
  ConflictError(super.message,
      {super.code, super.status, super.messageHi, super.messageHinglish,
      super.messageEn});
}

/// 413 — upload/body quota se bada.
class PayloadTooLargeError extends GharBaseError {
  PayloadTooLargeError(super.message,
      {super.code, super.status, super.messageHi, super.messageHinglish,
      super.messageEn});
}

/// 429 — [retryAfter] seconds jab server bheje.
class RateLimitError extends GharBaseError {
  RateLimitError(super.message,
      {super.code, super.status, super.messageHi, super.messageHinglish,
      super.messageEn, this.retryAfter});

  final int? retryAfter;
}

/// 5xx — server-side gadbad.
class ServerError extends GharBaseError {
  ServerError(super.message,
      {super.code, super.status, super.messageHi, super.messageHinglish,
      super.messageEn});
}

/// Connection refused / DNS / timeout — server tak nahi pahunche.
class NetworkError extends GharBaseError {
  NetworkError(super.message,
      {super.code, super.status, super.messageHi, super.messageHinglish,
      super.messageEn});
}

/// Response expected JSON envelope nahi tha.
class ProtocolError extends GharBaseError {
  ProtocolError(super.message,
      {super.code, super.status, super.messageHi, super.messageHinglish,
      super.messageEn});
}

typedef _ErrorFactory = GharBaseError Function(
  String message, {
  String? code,
  int? status,
  String? messageHi,
  String? messageHinglish,
  String? messageEn,
});

_ErrorFactory _factoryFor(String? code, int? status) {
  const byCode = <String, String>{
    'validation': 'validation',
    'bad_request': 'validation',
    'bad_json': 'validation',
    'bad_content_type': 'validation',
    'password_policy': 'validation',
    'auth_error': 'validation',
    'method_not_allowed': 'validation',
    'unauthenticated': 'auth',
    'invalid_credentials': 'auth',
    'mfa_invalid': 'auth',
    'step_up_failed': 'auth',
    'csrf': 'permission',
    'forbidden': 'permission',
    'host_not_allowed': 'permission',
    'not_found': 'notfound',
    'conflict': 'conflict',
    'body_too_large': 'toolarge',
    'quota_exceeded': 'toolarge',
    'headers_too_large': 'toolarge',
    'rate_limited': 'ratelimit',
    'internal': 'server',
    'validation_error': 'validation',
    'unauthorized': 'auth',
    'permission_denied': 'permission',
    'payload_too_large': 'toolarge',
  };
  const byStatus = <int, String>{
    400: 'validation',
    401: 'auth',
    403: 'permission',
    404: 'notfound',
    405: 'validation',
    409: 'conflict',
    413: 'toolarge',
    415: 'validation',
    422: 'validation',
    429: 'ratelimit',
    431: 'toolarge',
  };
  final kind = byCode[code] ?? byStatus[status] ??
      ((status != null && status >= 500) ? 'server' : 'base');
  switch (kind) {
    case 'validation':
      return ValidationError.new;
    case 'auth':
      return AuthError.new;
    case 'permission':
      return PermissionDeniedError.new;
    case 'notfound':
      return NotFoundError.new;
    case 'conflict':
      return ConflictError.new;
    case 'toolarge':
      return PayloadTooLargeError.new;
    case 'server':
      return ServerError.new;
    default:
      return GharBaseError.new;
  }
}

/// Error envelope se sahi typed error banao. Rate-limit ke liye
/// [retryAfter] alag se pass karo (header se aata hai).
GharBaseError errorFromEnvelope(int status, Object? error,
    {int? retryAfter}) {
  final map = error is Map ? error : const <String, Object?>{};
  String? str(String key) {
    final v = map[key];
    return v is String && v.isNotEmpty ? v : null;
  }

  final code = str('code');
  final messageEn =
      str('message_en') ?? str('message') ?? 'GharBase request failed (HTTP $status)';
  final messageHi = str('message_hi');
  final messageHinglish = str('message_hinglish');
  // Hindi pehle: dukaan user ko yahi dikhega.
  final message = messageHi ?? messageHinglish ?? messageEn;
  if (code == 'rate_limited' || status == 429) {
    return RateLimitError(message,
        code: code,
        status: status,
        messageHi: messageHi,
        messageHinglish: messageHinglish,
        messageEn: messageEn,
        retryAfter: retryAfter);
  }
  return _factoryFor(code, status)(message,
      code: code,
      status: status,
      messageHi: messageHi,
      messageHinglish: messageHinglish,
      messageEn: messageEn);
}
