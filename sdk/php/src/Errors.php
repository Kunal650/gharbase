<?php
declare(strict_types=1);

namespace GharBase;

/**
 * Typed exceptions for the GharBase PHP SDK (Task 165).
 *
 * Server errors use the envelope (verified live in Wave 5 Task 35):
 *   {"ok": false,
 *    "error": {"code": "...", "message_en": "...",
 *              "message_hinglish": "...", "message_hi": "..."}}
 *
 * Har field verbatim preserve hota hai. Exception message Hindi
 * pehle (message_hi, phir message_hinglish, phir English) — dukaan
 * user ko wahi dikhta hai; English ->messageEn mein logs ke liye.
 */
class GharBaseError extends \RuntimeException
{
    public ?string $errorCode;
    public ?int $status;
    public ?string $messageHi;
    public ?string $messageHinglish;
    public string $messageEn;

    public function __construct(
        string $message,
        ?string $errorCode = null,
        ?int $status = null,
        ?string $messageHi = null,
        ?string $messageHinglish = null,
        ?string $messageEn = null
    ) {
        parent::__construct($message);
        $this->errorCode = $errorCode;
        $this->status = $status;
        $this->messageHi = $messageHi;
        $this->messageHinglish = $messageHinglish;
        $this->messageEn = $messageEn ?? $message;
    }
}

/** 400 / 422 — bad input (client-side bhi, request se pehle). */
class ValidationError extends GharBaseError
{
}

/** 401 — not logged in, session expired, or bad credentials. */
class AuthError extends GharBaseError
{
}

/**
 * Password sahi, session abhi NAHI bana (Task 92/102).
 *
 * Server HTTP 200 par mfa_required + short-lived (5-minute),
 * attempt-capped challenge_token deta hai. Ye login nahi hai:
 * completeMfaLogin(challengeToken, code) safal hone tak koi
 * session cookie nahi banti. challengeToken ko password jaisa
 * rakho — kabhi log mat karo. expiresAt epoch seconds hai.
 */
class MfaRequiredError extends AuthError
{
    public ?string $challengeToken;
    /** @var int|float|null */
    public $expiresAt;

    public function __construct(
        string $message,
        ?string $challengeToken = null,
        $expiresAt = null,
        ?string $messageHi = null,
        ?string $messageHinglish = null,
        ?string $messageEn = null
    ) {
        parent::__construct(
            $message,
            'mfa_required',
            200,
            $messageHi,
            $messageHinglish,
            $messageEn
        );
        $this->challengeToken = $challengeToken;
        $this->expiresAt = $expiresAt;
    }

    /**
     * Audit4 L3: var_dump mein challenge token kabhi na dikhe.
     * Field khud completeMfaLogin ke liye padhna zaroori hai,
     * isliye sirf debug output redact hota hai.
     *
     * @return array<string,mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'errorCode' => $this->errorCode,
            'status' => $this->status,
            'messageHi' => $this->messageHi,
            'messageHinglish' => $this->messageHinglish,
            'messageEn' => $this->messageEn,
            'challengeToken' => '[redacted]',
            'expiresAt' => $this->expiresAt,
        ];
    }
}

/** 403 — logged in but not allowed (deny-by-default tables). */
class PermissionDeniedError extends GharBaseError
{
}

/** 404 — missing row/file, or another owner's row (IDOR defence). */
class NotFoundError extends GharBaseError
{
}

/** 409 — e.g. unique-column clash. */
class ConflictError extends GharBaseError
{
}

/** 413 — upload/body over quota. */
class PayloadTooLargeError extends GharBaseError
{
}

/** 429 — retryAfter seconds jab server bheje. */
class RateLimitError extends GharBaseError
{
    public ?int $retryAfter;

    public function __construct(
        string $message,
        ?string $errorCode = null,
        ?int $status = null,
        ?string $messageHi = null,
        ?string $messageHinglish = null,
        ?string $messageEn = null,
        ?int $retryAfter = null
    ) {
        parent::__construct(
            $message,
            $errorCode,
            $status,
            $messageHi,
            $messageHinglish,
            $messageEn
        );
        $this->retryAfter = $retryAfter;
    }
}

/** 5xx — server-side failure. */
class ServerError extends GharBaseError
{
}

/** Connection refused / DNS / timeout — server unreachable. */
class NetworkError extends GharBaseError
{
}

/** Response expected JSON envelope nahi tha. */
class ProtocolError extends GharBaseError
{
}

/**
 * Error envelope dict se sahi typed exception banao.
 *
 * @param array<string,mixed>|null $error
 */
function errorFromEnvelope(?int $status, $error, ?int $retryAfter = null): GharBaseError
{
    if (!is_array($error)) {
        $error = [];
    }
    $code = isset($error['code']) && is_string($error['code'])
        ? $error['code'] : null;
    $messageEn = $error['message_en'] ?? $error['message']
        ?? ('GharBase request failed (HTTP ' . ($status ?? 0) . ')');
    if (!is_string($messageEn)) {
        $messageEn = 'GharBase request failed';
    }
    $messageHi = isset($error['message_hi']) && is_string($error['message_hi'])
        ? $error['message_hi'] : null;
    $messageHinglish = isset($error['message_hinglish'])
        && is_string($error['message_hinglish'])
        ? $error['message_hinglish'] : null;

    $codeMap = [
        // Codes the canonical server actually sends (Task 35 live check).
        'validation' => ValidationError::class,
        'bad_request' => ValidationError::class,
        'bad_json' => ValidationError::class,
        'bad_content_type' => ValidationError::class,
        'password_policy' => ValidationError::class,
        'auth_error' => ValidationError::class,
        'method_not_allowed' => ValidationError::class,
        'unauthenticated' => AuthError::class,
        'invalid_credentials' => AuthError::class,
        'mfa_invalid' => AuthError::class,
        'step_up_failed' => AuthError::class,
        'csrf' => PermissionDeniedError::class,
        'forbidden' => PermissionDeniedError::class,
        'host_not_allowed' => PermissionDeniedError::class,
        'not_found' => NotFoundError::class,
        'conflict' => ConflictError::class,
        'body_too_large' => PayloadTooLargeError::class,
        'quota_exceeded' => PayloadTooLargeError::class,
        'headers_too_large' => PayloadTooLargeError::class,
        'rate_limited' => RateLimitError::class,
        'internal' => ServerError::class,
        // Older documented aliases, kept harmless.
        'validation_error' => ValidationError::class,
        'unauthorized' => AuthError::class,
        'permission_denied' => PermissionDeniedError::class,
        'payload_too_large' => PayloadTooLargeError::class,
    ];
    $statusMap = [
        400 => ValidationError::class,
        401 => AuthError::class,
        403 => PermissionDeniedError::class,
        404 => NotFoundError::class,
        405 => ValidationError::class,
        409 => ConflictError::class,
        413 => PayloadTooLargeError::class,
        415 => ValidationError::class,
        422 => ValidationError::class,
        429 => RateLimitError::class,
        431 => PayloadTooLargeError::class,
    ];
    $cls = ($code !== null && isset($codeMap[$code]))
        ? $codeMap[$code]
        : ($status !== null && isset($statusMap[$status])
            ? $statusMap[$status] : null);
    if ($cls === null) {
        $cls = ($status !== null && $status >= 500)
            ? ServerError::class : GharBaseError::class;
    }
    // Hindi pehle: dukaan user ko getMessage() dikhta hai.
    $message = $messageHi ?? $messageHinglish ?? $messageEn;
    if ($cls === RateLimitError::class) {
        return new RateLimitError(
            $message,
            $code,
            $status,
            $messageHi,
            $messageHinglish,
            $messageEn,
            $retryAfter
        );
    }
    return new $cls($message, $code, $status, $messageHi, $messageHinglish, $messageEn);
}
