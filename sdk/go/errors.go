package gharbase

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
)

// Typed errors for the GharBase Go SDK.
//
// Server errors use the envelope (verified live in Wave 5 Task 35):
//
//	{"ok": false,
//	 "error": {"code": "...", "message_hi": "...",
//	           "message_hinglish": "...", "message_en": "..."}}
//
// Error.Error() is Hindi-first (message_hi, then message_hinglish,
// then English) because the dukaan user is who reads it; MessageEn
// stays available for logs. Use errors.As to branch on the typed
// wrappers below, e.g. var authErr *AuthError.
//
// The base type is named APIError (Error is an alias) because the
// typed wrappers embed it: embedding *Error would create a field
// named Error that shadows the Error() method, and the wrappers
// would not implement the error interface (CI, Task 345).
type APIError struct {
	Code            string
	Status          int
	MessageHi       string
	MessageHinglish string
	MessageEn       string
	// RetryAfter is set on 429 responses when the server sends a
	// Retry-After header (seconds). Nil otherwise.
	RetryAfter *int
}

// Error is the public name of the base error type; APIError is the
// same type under the name the wrappers embed.
type Error = APIError

func (e *APIError) Error() string {
	if e == nil {
		return "GharBase request failed"
	}
	switch {
	case e.MessageHi != "":
		return e.MessageHi
	case e.MessageHinglish != "":
		return e.MessageHinglish
	case e.MessageEn != "":
		return e.MessageEn
	default:
		return fmt.Sprintf("GharBase request failed (HTTP %d)", e.Status)
	}
}

// Typed wrappers. Each embeds *APIError (promoted Code/Status/
// Message*/RetryAfter fields) and unwraps to it, so errors.As
// finds both the wrapper and the base *Error.
type ValidationError struct{ *APIError }       // 400/422, also client-side
type AuthError struct{ *APIError }             // 401
type PermissionDeniedError struct{ *APIError } // 403
type NotFoundError struct{ *APIError }         // 404 (incl. other owner's row)
type ConflictError struct{ *APIError }         // 409
type PayloadTooLargeError struct{ *APIError }  // 413
type RateLimitError struct{ *APIError }        // 429, see RetryAfter
type ServerError struct{ *APIError }           // 5xx
type NetworkError struct{ *APIError }          // unreachable / timeout
type ProtocolError struct{ *APIError }         // not the JSON envelope

func (e *ValidationError) Unwrap() error {
	if e == nil || e.APIError == nil {
		return nil
	}
	return e.APIError
}

func (e *AuthError) Unwrap() error {
	if e == nil || e.APIError == nil {
		return nil
	}
	return e.APIError
}

func (e *PermissionDeniedError) Unwrap() error {
	if e == nil || e.APIError == nil {
		return nil
	}
	return e.APIError
}

func (e *NotFoundError) Unwrap() error {
	if e == nil || e.APIError == nil {
		return nil
	}
	return e.APIError
}

func (e *ConflictError) Unwrap() error {
	if e == nil || e.APIError == nil {
		return nil
	}
	return e.APIError
}

func (e *PayloadTooLargeError) Unwrap() error {
	if e == nil || e.APIError == nil {
		return nil
	}
	return e.APIError
}

func (e *RateLimitError) Unwrap() error {
	if e == nil || e.APIError == nil {
		return nil
	}
	return e.APIError
}

func (e *ServerError) Unwrap() error {
	if e == nil || e.APIError == nil {
		return nil
	}
	return e.APIError
}

func (e *NetworkError) Unwrap() error {
	if e == nil || e.APIError == nil {
		return nil
	}
	return e.APIError
}

func (e *ProtocolError) Unwrap() error {
	if e == nil || e.APIError == nil {
		return nil
	}
	return e.APIError
}

// MFARequiredError means the password was accepted but NO session
// was minted yet (Task 92/102). The server answered HTTP 200 with
// mfa_required and a short-lived, attempt-capped challenge token.
// Finish with Client.CompleteMFALogin(ctx, ChallengeToken, code)
// using a TOTP or recovery code. Treat ChallengeToken like a
// password — never log it. ExpiresAt is epoch seconds (0 if the
// server did not send it).
type MFARequiredError struct {
	*APIError
	ChallengeToken string
	ExpiresAt      float64
}

// Audit4 L3: the challenge token must never appear in formatted
// or logged output. Error/String/Format all redact it; the field
// itself stays readable for CompleteMFALogin.
func (e *MFARequiredError) Error() string {
	if e == nil || e.APIError == nil {
		return "MFA code required."
	}
	return e.APIError.Error()
}

func (e *MFARequiredError) Unwrap() error {
	if e == nil || e.APIError == nil {
		return nil
	}
	return e.APIError
}

func (e *MFARequiredError) redacted() string {
	code, status, messageEn := "", 0, ""
	expiresAt := 0.0
	if e != nil {
		expiresAt = e.ExpiresAt
		if e.APIError != nil {
			code, status, messageEn = e.Code, e.Status, e.MessageEn
		}
	}
	return fmt.Sprintf(
		"MFARequiredError{Code:%q Status:%d MessageEn:%q "+
			"ChallengeToken:[redacted] ExpiresAt:%v}",
		code, status, messageEn, expiresAt)
}

func (e *MFARequiredError) String() string { return e.redacted() }

func (e *MFARequiredError) Format(f fmt.State, verb rune) {
	switch verb {
	case 'v':
		if f.Flag('#') || f.Flag('+') {
			_, _ = io.WriteString(f, e.redacted())
			return
		}
		_, _ = io.WriteString(f, e.Error())
	case 'q':
		_, _ = fmt.Fprintf(f, "%q", e.Error())
	default:
		_, _ = io.WriteString(f, e.Error())
	}
}

func validationErrorf(format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	return &ValidationError{&Error{
		Code: "validation", MessageEn: msg, MessageHinglish: msg,
	}}
}

var statusErrorKind = map[int]func(*Error) error{
	400: func(e *Error) error { return &ValidationError{e} },
	401: func(e *Error) error { return &AuthError{e} },
	403: func(e *Error) error { return &PermissionDeniedError{e} },
	404: func(e *Error) error { return &NotFoundError{e} },
	405: func(e *Error) error { return &ValidationError{e} },
	409: func(e *Error) error { return &ConflictError{e} },
	413: func(e *Error) error { return &PayloadTooLargeError{e} },
	415: func(e *Error) error { return &ValidationError{e} },
	422: func(e *Error) error { return &ValidationError{e} },
	429: func(e *Error) error { return &RateLimitError{e} },
	431: func(e *Error) error { return &PayloadTooLargeError{e} },
}

// Error codes the canonical server actually sends (Task 35 live
// check), plus older documented aliases kept harmless.
var codeErrorKind = map[string]func(*Error) error{
	"validation":        func(e *Error) error { return &ValidationError{e} },
	"bad_request":       func(e *Error) error { return &ValidationError{e} },
	"bad_json":          func(e *Error) error { return &ValidationError{e} },
	"bad_content_type":  func(e *Error) error { return &ValidationError{e} },
	"password_policy":   func(e *Error) error { return &ValidationError{e} },
	"auth_error":        func(e *Error) error { return &ValidationError{e} },
	"method_not_allowed": func(e *Error) error { return &ValidationError{e} },
	"unauthenticated":   func(e *Error) error { return &AuthError{e} },
	"invalid_credentials": func(e *Error) error { return &AuthError{e} },
	"mfa_invalid":       func(e *Error) error { return &AuthError{e} },
	"step_up_failed":    func(e *Error) error { return &AuthError{e} },
	"csrf":              func(e *Error) error { return &PermissionDeniedError{e} },
	"forbidden":         func(e *Error) error { return &PermissionDeniedError{e} },
	"host_not_allowed":  func(e *Error) error { return &PermissionDeniedError{e} },
	"not_found":         func(e *Error) error { return &NotFoundError{e} },
	"conflict":          func(e *Error) error { return &ConflictError{e} },
	"body_too_large":    func(e *Error) error { return &PayloadTooLargeError{e} },
	"quota_exceeded":    func(e *Error) error { return &PayloadTooLargeError{e} },
	"headers_too_large": func(e *Error) error { return &PayloadTooLargeError{e} },
	"rate_limited":      func(e *Error) error { return &RateLimitError{e} },
	"internal":          func(e *Error) error { return &ServerError{e} },
	"validation_error":  func(e *Error) error { return &ValidationError{e} },
	"unauthorized":      func(e *Error) error { return &AuthError{e} },
	"permission_denied": func(e *Error) error { return &PermissionDeniedError{e} },
	"payload_too_large": func(e *Error) error { return &PayloadTooLargeError{e} },
}

type errorEnvelope struct {
	Code            string `json:"code"`
	MessageHi       string `json:"message_hi"`
	MessageHinglish string `json:"message_hinglish"`
	MessageEn       string `json:"message_en"`
	Message         string `json:"message"`
}

// errorFromEnvelope builds the right typed error from the envelope's
// error object (raw may be nil/empty for non-JSON failures).
func errorFromEnvelope(status int, raw json.RawMessage, retryAfter string) error {
	var env errorEnvelope
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &env)
	}
	messageEn := env.MessageEn
	if messageEn == "" {
		messageEn = env.Message
	}
	if messageEn == "" {
		messageEn = fmt.Sprintf("GharBase request failed (HTTP %d)", status)
	}
	e := &Error{
		Code:            env.Code,
		Status:          status,
		MessageHi:       env.MessageHi,
		MessageHinglish: env.MessageHinglish,
		MessageEn:       messageEn,
	}
	if retryAfter != "" {
		if secs, err := strconv.Atoi(retryAfter); err == nil {
			e.RetryAfter = &secs
		}
	}
	if wrap, ok := codeErrorKind[env.Code]; ok {
		return wrap(e)
	}
	if wrap, ok := statusErrorKind[status]; ok {
		return wrap(e)
	}
	if status >= 500 {
		return &ServerError{e}
	}
	return e
}
