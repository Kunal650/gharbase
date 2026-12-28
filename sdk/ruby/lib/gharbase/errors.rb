# Typed errors for the GharBase Ruby SDK.
#
# Server errors use the envelope (verified live in Wave 5 Task 35):
#
#   {"ok": false,
#    "error": {"code": "...", "message_hi": "...",
#              "message_hinglish": "...", "message_en": "..."}}
#
# Error#message is Hindi-first (message_hi, then message_hinglish,
# then English) because the dukaan user is who reads it; message_en
# stays available for logs. Rescue the typed subclasses to branch,
# e.g. `rescue GharBase::AuthError`.

module GharBase
  class Error < StandardError
    attr_reader :code, :status, :message_hi, :message_hinglish,
                :message_en, :retry_after

    def initialize(message_en = nil, code: nil, status: nil,
                   message_hi: nil, message_hinglish: nil,
                   retry_after: nil)
      @code = code
      @status = status
      @message_hi = message_hi
      @message_hinglish = message_hinglish
      @message_en = message_en
      @retry_after = retry_after
      super(message_hi || message_hinglish || message_en ||
            "GharBase request failed (HTTP #{status})")
    end
  end

  class ValidationError < Error; end       # 400/422, also client-side
  class AuthError < Error; end             # 401
  class PermissionDeniedError < Error; end # 403
  class NotFoundError < Error; end         # 404 (incl. other owner's row)
  class ConflictError < Error; end         # 409
  class PayloadTooLargeError < Error; end  # 413
  class RateLimitError < Error; end        # 429, see retry_after
  class ServerError < Error; end           # 5xx
  class NetworkError < Error; end          # unreachable / timeout / TLS
  class ProtocolError < Error; end         # not the JSON envelope

  # The password was accepted but NO session was minted yet
  # (Task 92/102). The server answered HTTP 200 with mfa_required
  # and a short-lived, attempt-capped challenge token. Finish with
  # Client#complete_mfa_login(challenge_token, code) using a TOTP
  # or recovery code. Treat challenge_token like a password --
  # never log it. expires_at is epoch seconds (nil if not sent).
  class MfaRequiredError < Error
    attr_reader :challenge_token, :expires_at

    def initialize(message_en = nil, challenge_token:, expires_at: nil,
                   **kwargs)
      @challenge_token = challenge_token
      @expires_at = expires_at
      super(message_en, **kwargs)
    end
  end

  # Client-side validation failure (bad table name, bad limit, ...).
  def self.validation_error(message)
    ValidationError.new(message, code: "validation",
                                 message_hinglish: message)
  end

  STATUS_ERROR_KIND = {
    400 => ValidationError, 401 => AuthError,
    403 => PermissionDeniedError, 404 => NotFoundError,
    405 => ValidationError, 409 => ConflictError,
    413 => PayloadTooLargeError, 415 => ValidationError,
    422 => ValidationError, 429 => RateLimitError,
    431 => PayloadTooLargeError
  }.freeze

  # Error codes the canonical server actually sends (Task 35 live
  # check), plus older documented aliases kept harmless.
  CODE_ERROR_KIND = {
    "validation" => ValidationError,
    "bad_request" => ValidationError,
    "bad_json" => ValidationError,
    "bad_content_type" => ValidationError,
    "password_policy" => ValidationError,
    "auth_error" => ValidationError,
    "method_not_allowed" => ValidationError,
    "unauthenticated" => AuthError,
    "invalid_credentials" => AuthError,
    "mfa_invalid" => AuthError,
    "step_up_failed" => AuthError,
    "csrf" => PermissionDeniedError,
    "forbidden" => PermissionDeniedError,
    "host_not_allowed" => PermissionDeniedError,
    "not_found" => NotFoundError,
    "conflict" => ConflictError,
    "body_too_large" => PayloadTooLargeError,
    "quota_exceeded" => PayloadTooLargeError,
    "headers_too_large" => PayloadTooLargeError,
    "rate_limited" => RateLimitError,
    "internal" => ServerError,
    "validation_error" => ValidationError,
    "unauthorized" => AuthError,
    "permission_denied" => PermissionDeniedError,
    "payload_too_large" => PayloadTooLargeError
  }.freeze

  # Build the right typed error from the envelope's error object
  # (error may be nil for non-JSON failures).
  def self.error_from_envelope(status, error, retry_after: nil)
    error = {} unless error.is_a?(Hash)
    message_en = error["message_en"] || error["message"] ||
                 "GharBase request failed (HTTP #{status})"
    retry_secs = nil
    unless retry_after.nil?
      begin
        retry_secs = Integer(retry_after)
      rescue ArgumentError, TypeError
        retry_secs = nil
      end
    end
    kind = CODE_ERROR_KIND[error["code"]] ||
           STATUS_ERROR_KIND[status] ||
           (status >= 500 ? ServerError : Error)
    kind.new(message_en,
             code: error["code"], status: status,
             message_hi: error["message_hi"],
             message_hinglish: error["message_hinglish"],
             retry_after: retry_secs)
  end
end
