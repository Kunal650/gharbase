// Package gharbase is the Go SDK for GharBase — "Ek laptop, pura
// cloud", the Hindi-first self-hosted backend. Standard library
// only, zero dependencies.
//
// Wave 20 Task 157 of "10,000 Agents, Ek Cloud". Semantics mirror
// the Python/JS/Dart SDKs against the same server contract (cookie
// session + CSRF token on every mutation, raw-body file upload,
// /api/v1/events SSE, column:op:JSON-value filters). The server
// contract is the source of truth.
//
//	gb, err := gharbase.NewClient("http://127.0.0.1:8765")
//	if err != nil { log.Fatal(err) }
//	if _, err := gb.Login(ctx, "ram@example.com", "mera-lamba-password", nil); err != nil {
//		log.Fatal(err)
//	}
//	page, err := gb.ListRows(ctx, "grahak", &gharbase.ListOptions{
//		Filters: []gharbase.Filter{{Column: "balance", Op: gharbase.OpGTE, Value: 100}},
//		Sort:    "-balance",
//		Limit:   50,
//	})
//
// Row values decode with json.Number for numbers (integers stay
// exact); convert with .Int64()/.Float64() as needed.
package gharbase

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Version is the SDK version label (not a release; nothing has
// been published yet).
const Version = "0.1.0"

var tableNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

const maxLimit = 100 // server hard clamp (Task 12)

// Filter operators accepted by ListRows.
const (
	OpEq       = "eq"
	OpNe       = "ne"
	OpGT       = "gt"
	OpGTE      = "gte"
	OpLT       = "lt"
	OpLTE      = "lte"
	OpContains = "contains"
	OpSearch   = "search"
	OpSearchHi = "search_hi"
	OpIn       = "in"
	OpIsNull   = "is_null"
)

var filterOps = map[string]bool{
	OpEq: true, OpNe: true, OpGT: true, OpGTE: true, OpLT: true,
	OpLTE: true, OpContains: true, OpSearch: true, OpSearchHi: true,
	OpIn: true, OpIsNull: true,
}

// Row is one table row. Numbers are json.Number.
type Row map[string]any

// Filter is one (column, operator, value) condition. It travels as
// filter=column:op:<JSON value> so values keep their types: int
// stays int, Hindi text stays text, OpIn takes a slice, OpIsNull a
// bool. OpSearch means every term must appear exactly (Task 60);
// OpSearchHi is Hindi-samajhkar khoj — synonyms, nukta-fold and
// Hinglish (Task 111) — while exact search/contains keep nukta
// distinctions (किला is not क़िला).
type Filter struct {
	Column string
	Op     string
	Value  any
}

func (f Filter) encode() (string, error) {
	if !filterOps[f.Op] {
		return "", validationErrorf("unknown filter operator %q", f.Op)
	}
	raw, err := json.Marshal(f.Value)
	if err != nil {
		return "", validationErrorf("filter value JSON nahi ban paya: %v", err)
	}
	return f.Column + ":" + f.Op + ":" + string(raw), nil
}

// ListOptions controls ListRows/SearchHi paging and filtering.
// Limit 0 means the default page size (50); the server clamps at
// 100. For deep paging pass the previous page's NextCursor as
// Cursor (keyset seek, same cost at any depth) instead of a large
// Offset; the two cannot be combined.
type ListOptions struct {
	Filters []Filter
	Sort    string
	Limit   int
	Offset  int
	Cursor  string
}

// Page is one ListRows result.
type Page struct {
	Rows       []Row   `json:"rows"`
	Limit      int     `json:"limit"`
	Offset     int     `json:"offset"`
	Total      *int    `json:"total"`
	NextCursor *string `json:"next_cursor"`
}

// Event is one realtime Server-Sent Event. Data is parsed JSON
// when possible, otherwise the raw text.
type Event struct {
	Name  string
	Data  any
	ID    string
	Retry *int
}

// Client talks to one GharBase server (single origin).
//
// Auth is cookie + CSRF based (verified live, Task 35): Setup /
// Login store the session cookie and the csrf_token from the
// response; every mutating request sends X-CSRF-Token. Logout
// clears both. MFA accounts (Task 92): Login returns
// *MFARequiredError carrying the challenge token (no session
// exists yet) unless LoginOptions supplies a code/provider;
// CompleteMFALogin finishes it manually. WithSessionToken resumes
// an existing session (the CSRF token is then fetched lazily via
// /auth/me before the first mutation). WithAPIKey sends
// Authorization: Bearer <key> on table routes only (Task 33
// server contract; scopes enforced, other routes answer 403).
//
// A Client is safe for concurrent use.
type Client struct {
	baseURL       string
	httpClient    *http.Client
	language      string
	apiKey        string
	sessionCookie string

	mu        sync.Mutex
	cookies   map[string]string
	csrfToken string
	user      map[string]any
}

// Option configures a Client.
type Option func(*Client)

// WithAPIKey sets the API key (table routes only; see Client).
func WithAPIKey(key string) Option {
	return func(c *Client) { c.apiKey = key }
}

// WithSessionToken resumes an existing session. Treat the token
// like a password.
func WithSessionToken(token string) Option {
	return func(c *Client) {
		if token != "" {
			c.cookies[c.sessionCookie] = token
		}
	}
}

// WithSessionCookie overrides the session cookie name (default
// "gb_session"; the server may also set a "__Host-" prefixed one
// behind HTTPS, which SessionToken understands).
func WithSessionCookie(name string) Option {
	return func(c *Client) { c.sessionCookie = name }
}

// WithLanguage sets Accept-Language (default "hi").
func WithLanguage(lang string) Option {
	return func(c *Client) { c.language = lang }
}

// WithHTTPClient supplies a custom http.Client (proxies, TLS,
// tests). The default has a 15s timeout; Subscribe ignores it
// because the stream is long-lived — bound it with context.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) { c.httpClient = hc }
}

// WithTimeout sets the per-request timeout of the default client.
func WithTimeout(d time.Duration) Option {
	return func(c *Client) { c.httpClient.Timeout = d }
}

// NewClient creates a client for baseURL like
// "http://127.0.0.1:8765".
func NewClient(baseURL string, opts ...Option) (*Client, error) {
	parsed, err := url.Parse(baseURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.Host == "" {
		return nil, validationErrorf(
			"base_url http(s)://host[:port] hona chahiye, mila %q", baseURL)
	}
	c := &Client{
		baseURL:       strings.TrimRight(baseURL, "/"),
		httpClient:    &http.Client{Timeout: 15 * time.Second},
		language:      "hi",
		sessionCookie: "gb_session",
		cookies:       map[string]string{},
	}
	for _, opt := range opts {
		opt(c)
	}
	return c, nil
}

// BaseURL returns the server origin this client talks to.
func (c *Client) BaseURL() string { return c.baseURL }

// User returns the last known logged-in user, or nil.
func (c *Client) User() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.user
}

// SessionToken returns the current session token (for resume via
// WithSessionToken), or "" when logged out. Treat it like a
// password.
func (c *Client) SessionToken() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if tok := c.cookies[c.sessionCookie]; tok != "" {
		return tok
	}
	return c.cookies["__Host-"+c.sessionCookie]
}

func checkTable(table string) error {
	if !tableNameRe.MatchString(table) {
		return validationErrorf(
			"invalid table name %q: must match ^[a-z][a-z0-9_]{0,62}$", table)
	}
	return nil
}

func checkID(value any, what string) (string, error) {
	text := strings.TrimSpace(fmt.Sprint(value))
	if text == "" || strings.ContainsAny(text, `/\`) ||
		text == "." || text == ".." {
		return "", validationErrorf("invalid %s: %v", what, value)
	}
	return url.PathEscape(text), nil
}

// --- plumbing ------------------------------------------------------

func (c *Client) newRequest(ctx context.Context, method, reqPath string,
	params url.Values, body io.Reader) (*http.Request, error) {
	full := c.baseURL + reqPath
	if len(params) > 0 {
		full += "?" + params.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, full, body)
	if err != nil {
		return nil, &NetworkError{&Error{MessageEn: err.Error()}}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Language", c.language)
	req.Header.Set("User-Agent", "GharBase-Go-SDK/"+Version)

	c.mu.Lock()
	if len(c.cookies) > 0 {
		pairs := make([]string, 0, len(c.cookies))
		for name, value := range c.cookies {
			pairs = append(pairs, name+"="+value)
		}
		req.Header.Set("Cookie", strings.Join(pairs, "; "))
	}
	if c.csrfToken != "" {
		req.Header.Set("X-CSRF-Token", c.csrfToken)
	}
	c.mu.Unlock()

	// The wired server (Task 33) accepts keys ONLY as
	// Authorization: Bearer and ONLY on table routes — sending it
	// elsewhere earns 403 api_key_not_allowed_here, so scope it.
	if c.apiKey != "" && strings.HasPrefix(reqPath, "/api/v1/tables") {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	return req, nil
}

func (c *Client) storeCookies(resp *http.Response) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, cookie := range resp.Cookies() {
		if cookie.Name == "" {
			continue
		}
		if cookie.Value == "" || cookie.MaxAge < 0 {
			delete(c.cookies, cookie.Name)
		} else {
			c.cookies[cookie.Name] = cookie.Value
		}
	}
}

func (c *Client) do(req *http.Request) (*http.Response, error) {
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, &NetworkError{&Error{
			MessageEn: fmt.Sprintf(
				"GharBase server tak nahi pahunch paye / cannot reach %s: %v",
				c.baseURL, err),
			MessageHinglish: "GharBase server tak nahi pahunch paye. " +
				"Server chal raha hai kya, ye check karo.",
		}}
	}
	c.storeCookies(resp)
	return resp, nil
}

// captureAuth records csrf_token/user from a data object.
func (c *Client) captureAuth(data json.RawMessage) {
	var peek struct {
		CSRFToken string         `json:"csrf_token"`
		User      map[string]any `json:"user"`
	}
	if err := json.Unmarshal(data, &peek); err != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if peek.CSRFToken != "" {
		c.csrfToken = peek.CSRFToken
	}
	if peek.User != nil {
		c.user = peek.User
	}
}

// ensureCSRF fetches the CSRF token after a session-token resume.
// No-op when known or when clearly logged out (the server will
// answer 401 for the real request).
func (c *Client) ensureCSRF(ctx context.Context) {
	c.mu.Lock()
	known := c.csrfToken != "" || len(c.cookies) == 0
	c.mu.Unlock()
	if known {
		return
	}
	_, _ = c.Me(ctx) // let the real request surface the real error
}

func isMutating(method, reqPath string) bool {
	switch method {
	case http.MethodPost, http.MethodPatch, http.MethodPut, http.MethodDelete:
	default:
		return false
	}
	switch reqPath {
	case "/api/v1/auth/login", "/api/v1/auth/login/mfa", "/api/v1/setup":
		return false
	}
	return true
}

type envelope struct {
	OK    *bool           `json:"ok"`
	Data  json.RawMessage `json:"data"`
	Error json.RawMessage `json:"error"`
}

// requestJSON performs one envelope request and decodes data into
// out (which may be nil). Numbers decode as json.Number.
func (c *Client) requestJSON(ctx context.Context, method, reqPath string,
	params url.Values, body any, out any) error {
	if isMutating(method, reqPath) {
		c.ensureCSRF(ctx)
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return validationErrorf("request body JSON nahi ban paya: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := c.newRequest(ctx, method, reqPath, params, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	resp, err := c.do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return &NetworkError{&Error{MessageEn: err.Error()}}
	}
	retryAfter := resp.Header.Get("Retry-After")
	if len(raw) == 0 {
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		return errorFromEnvelope(resp.StatusCode, nil, retryAfter)
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil || env.OK == nil {
		if resp.StatusCode >= 400 {
			return errorFromEnvelope(resp.StatusCode, nil, retryAfter)
		}
		return &ProtocolError{&Error{
			Status:    resp.StatusCode,
			MessageEn: fmt.Sprintf("Server ne JSON envelope nahi bheja (HTTP %d)", resp.StatusCode),
		}}
	}
	if !*env.OK {
		return errorFromEnvelope(resp.StatusCode, env.Error, retryAfter)
	}
	if resp.StatusCode >= 400 {
		return &ProtocolError{&Error{
			Status:    resp.StatusCode,
			MessageEn: fmt.Sprintf("Envelope ok=true lekin HTTP %d", resp.StatusCode),
		}}
	}
	c.captureAuth(env.Data)
	if out == nil || len(env.Data) == 0 || string(env.Data) == "null" {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(env.Data))
	dec.UseNumber()
	if err := dec.Decode(out); err != nil {
		return &ProtocolError{&Error{
			Status:    resp.StatusCode,
			MessageEn: "data decode nahi hua: " + err.Error(),
		}}
	}
	return nil
}

// requestRaw performs one non-envelope request (file download, CSV
// export) and returns body + headers.
func (c *Client) requestRaw(ctx context.Context, method, reqPath string,
	params url.Values, body io.Reader, contentType string) ([]byte, http.Header, error) {
	if isMutating(method, reqPath) {
		c.ensureCSRF(ctx)
	}
	req, err := c.newRequest(ctx, method, reqPath, params, body)
	if err != nil {
		return nil, nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, &NetworkError{&Error{MessageEn: err.Error()}}
	}
	if resp.StatusCode >= 400 {
		var env envelope
		_ = json.Unmarshal(raw, &env)
		return nil, nil, errorFromEnvelope(
			resp.StatusCode, env.Error, resp.Header.Get("Retry-After"))
	}
	return raw, resp.Header, nil
}

func (c *Client) clearAuthState() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cookies = map[string]string{}
	c.csrfToken = ""
	c.user = nil
}

// --- auth ----------------------------------------------------------

// Health returns public liveness {status, service} (detail is
// admin-only); use SetupStatus for needs_setup.
func (c *Client) Health(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.requestJSON(ctx, http.MethodGet, "/api/v1/health", nil, nil, &out)
	return out, err
}

// SetupStatus reports {"needs_setup": bool} — first admin bana
// hai ya nahi.
func (c *Client) SetupStatus(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.requestJSON(ctx, http.MethodGet, "/api/v1/setup/status", nil, nil, &out)
	return out, err
}

// Setup creates the first admin with the one-time token printed by
// the server console at first start. It logs the new admin in and
// returns the user.
func (c *Client) Setup(ctx context.Context, email, password, setupToken string) (map[string]any, error) {
	var data struct {
		User map[string]any `json:"user"`
	}
	err := c.requestJSON(ctx, http.MethodPost, "/api/v1/setup", nil,
		map[string]any{
			"email": email, "password": password,
			"setup_token": setupToken,
		}, &data)
	return data.User, err
}

// MFAChallenge is handed to LoginOptions.MFACodeProvider.
type MFAChallenge struct {
	ChallengeToken  string
	ExpiresAt       float64 // epoch seconds
	MessageHi       string
	MessageHinglish string
}

// LoginOptions carries the optional MFA second step for Login.
// Set at most one of MFACode / MFACodeProvider.
type LoginOptions struct {
	// MFACode is a TOTP or recovery code, used only if the
	// server asks for the second step.
	MFACode string
	// MFACodeProvider is called with the challenge and returns
	// the code. Returning "" (or an error) re-raises
	// *MFARequiredError with the same challenge.
	MFACodeProvider func(MFAChallenge) (string, error)
}

func checkMFACode(code string) (string, error) {
	code = strings.TrimSpace(code)
	if code == "" {
		return "", validationErrorf(
			"MFA code khali nahi ho sakta / MFA code is required")
	}
	return code, nil
}

// Login logs in and stores the session cookie; it returns the
// user. MFA accounts (Task 92): the password step alone mints NO
// session. Without a code Login returns *MFARequiredError
// (ChallengeToken, ExpiresAt; local auth state is cleared so no
// stale session can be mistaken for this login) and the caller
// finishes with CompleteMFALogin. Or pass LoginOptions with a
// code/provider. There is no bypass: a session exists only after
// the server accepts the second step. Audit3 L2: any login
// attempt first drops local auth state, so a failed
// account-switch login cannot leave the old session answering
// Me() as the old user.
func (c *Client) Login(ctx context.Context, email, password string,
	opts *LoginOptions) (map[string]any, error) {
	var code string
	var provider func(MFAChallenge) (string, error)
	if opts != nil {
		if opts.MFACode != "" && opts.MFACodeProvider != nil {
			return nil, validationErrorf(
				"MFACode ya MFACodeProvider, dono nahi / pass one")
		}
		if opts.MFACode != "" {
			checked, err := checkMFACode(opts.MFACode)
			if err != nil {
				return nil, err
			}
			code = checked
		}
		provider = opts.MFACodeProvider
	}
	c.clearAuthState()
	var data struct {
		User            map[string]any `json:"user"`
		MFARequired     bool           `json:"mfa_required"`
		ChallengeToken  string         `json:"challenge_token"`
		ExpiresAt       float64        `json:"expires_at"`
		MessageHi       string         `json:"message_hi"`
		MessageHinglish string         `json:"message_hinglish"`
	}
	if err := c.requestJSON(ctx, http.MethodPost, "/api/v1/auth/login", nil,
		map[string]any{"email": email, "password": password}, &data); err != nil {
		return nil, err
	}
	if !data.MFARequired {
		return data.User, nil
	}
	if data.ChallengeToken == "" {
		return nil, &ProtocolError{&Error{
			Status:    200,
			MessageEn: "Server ne mfa_required bheja par challenge_token nahi",
		}}
	}
	// No session was minted; drop any stale local auth so it
	// cannot be mistaken for this pending login.
	c.clearAuthState()
	message := data.MessageHi
	if message == "" {
		message = data.MessageHinglish
	}
	if message == "" {
		message = "Password sahi hai. Ab authenticator app ka code dalo."
	}
	required := &MFARequiredError{
		Error: &Error{
			Code: "mfa_required", Status: 200,
			MessageHi: data.MessageHi, MessageHinglish: message,
			MessageEn: "Password accepted; MFA code required.",
		},
		ChallengeToken: data.ChallengeToken,
		ExpiresAt:      data.ExpiresAt,
	}
	if code == "" && provider != nil {
		provided, err := provider(MFAChallenge{
			ChallengeToken:  data.ChallengeToken,
			ExpiresAt:       data.ExpiresAt,
			MessageHi:       data.MessageHi,
			MessageHinglish: data.MessageHinglish,
		})
		if err != nil || strings.TrimSpace(provided) == "" {
			return nil, required
		}
		checked, err := checkMFACode(provided)
		if err != nil {
			return nil, err
		}
		code = checked
	}
	if code == "" {
		return nil, required
	}
	return c.CompleteMFALogin(ctx, data.ChallengeToken, code)
}

// CompleteMFALogin is the second login step (Task 92): challenge
// + TOTP/recovery code -> session. It returns the user and stores
// the session cookie/CSRF. A wrong/expired/burned challenge
// returns *AuthError (code mfa_invalid); no session is minted and
// local auth state stays cleared. The challenge is short-lived
// and attempt-capped server-side — after it dies, start again
// from Login.
func (c *Client) CompleteMFALogin(ctx context.Context,
	challengeToken, code string) (map[string]any, error) {
	if strings.TrimSpace(challengeToken) == "" {
		return nil, validationErrorf(
			"challenge_token khali nahi ho sakta / challenge_token is required")
	}
	checked, err := checkMFACode(code)
	if err != nil {
		return nil, err
	}
	c.clearAuthState()
	var data struct {
		User map[string]any `json:"user"`
	}
	err = c.requestJSON(ctx, http.MethodPost, "/api/v1/auth/login/mfa", nil,
		map[string]any{
			"challenge_token": strings.TrimSpace(challengeToken),
			"code":            checked,
		}, &data)
	return data.User, err
}

// Logout logs out server-side and drops local cookies/CSRF
// (always, even if the request fails).
func (c *Client) Logout(ctx context.Context) error {
	err := c.requestJSON(ctx, http.MethodPost, "/api/v1/auth/logout",
		nil, map[string]any{}, nil)
	c.clearAuthState()
	return err
}

// Me returns the current logged-in user; it returns *AuthError
// when not logged in. It also refreshes the stored CSRF token.
func (c *Client) Me(ctx context.Context) (map[string]any, error) {
	var data struct {
		User map[string]any `json:"user"`
	}
	err := c.requestJSON(ctx, http.MethodGet, "/api/v1/auth/me", nil, nil, &data)
	return data.User, err
}

// --- table admin ---------------------------------------------------

// ListTables returns names of tables this user may read.
func (c *Client) ListTables(ctx context.Context) ([]string, error) {
	var data struct {
		Tables []string `json:"tables"`
	}
	err := c.requestJSON(ctx, http.MethodGet, "/api/v1/tables", nil, nil, &data)
	return data.Tables, err
}

// CreateTable creates a table (admin). Columns are maps like
// {"name": "balance", "type": "int", "required": true}; server
// column types: text/int/real/bool/datetime/json/reference.
// Reference columns carry "references": "<table>" and optionally
// "on_delete": "restrict"|"set_null" (cascade does not exist).
func (c *Client) CreateTable(ctx context.Context, name string,
	columns []map[string]any) (map[string]any, error) {
	if err := checkTable(name); err != nil {
		return nil, err
	}
	var data struct {
		Table map[string]any `json:"table"`
	}
	err := c.requestJSON(ctx, http.MethodPost, "/api/v1/tables", nil,
		map[string]any{"name": name, "columns": columns}, &data)
	return data.Table, err
}

// DescribeTable returns one table's description.
func (c *Client) DescribeTable(ctx context.Context, name string) (map[string]any, error) {
	if err := checkTable(name); err != nil {
		return nil, err
	}
	var data struct {
		Table map[string]any `json:"table"`
	}
	err := c.requestJSON(ctx, http.MethodGet, "/api/v1/tables/"+name,
		nil, nil, &data)
	return data.Table, err
}

// TablePermissions patches a table's rules (admin). Empty rule
// strings and a nil OwnerOnly are left unchanged. Rules:
// "admin"/"member"/"public". Tables are deny-by-default until
// explicitly opened.
type TablePermissions struct {
	ReadRule  string
	WriteRule string
	OwnerOnly *bool
}

// SetTablePermissions opens/closes a table (admin).
func (c *Client) SetTablePermissions(ctx context.Context, name string,
	perms TablePermissions) (map[string]any, error) {
	if err := checkTable(name); err != nil {
		return nil, err
	}
	body := map[string]any{}
	if perms.ReadRule != "" {
		body["read_rule"] = perms.ReadRule
	}
	if perms.WriteRule != "" {
		body["write_rule"] = perms.WriteRule
	}
	if perms.OwnerOnly != nil {
		body["owner_only"] = *perms.OwnerOnly
	}
	var data struct {
		Table map[string]any `json:"table"`
	}
	err := c.requestJSON(ctx, http.MethodPatch,
		"/api/v1/tables/"+name+"/permissions", nil, body, &data)
	return data.Table, err
}

// --- table CRUD ----------------------------------------------------

// ListRows returns one page of rows. See ListOptions and Filter.
func (c *Client) ListRows(ctx context.Context, table string,
	opts *ListOptions) (*Page, error) {
	if err := checkTable(table); err != nil {
		return nil, err
	}
	if opts == nil {
		opts = &ListOptions{}
	}
	limit := opts.Limit
	if limit == 0 {
		limit = 50
	}
	if limit < 1 || limit > maxLimit {
		return nil, validationErrorf("limit 1..%d ho, mila %d", maxLimit, limit)
	}
	if opts.Offset < 0 {
		return nil, validationErrorf("offset negative nahi ho sakta")
	}
	if opts.Cursor != "" && opts.Offset != 0 {
		return nil, validationErrorf(
			"offset ya cursor, dono nahi / pass either offset or cursor")
	}
	params := url.Values{}
	params.Set("offset", strconv.Itoa(opts.Offset))
	params.Set("limit", strconv.Itoa(limit))
	if opts.Cursor != "" {
		params.Set("cursor", opts.Cursor)
	}
	if opts.Sort != "" {
		params.Set("sort", opts.Sort)
	}
	for _, filter := range opts.Filters {
		encoded, err := filter.encode()
		if err != nil {
			return nil, err
		}
		params.Add("filter", encoded)
	}
	var page Page
	err := c.requestJSON(ctx, http.MethodGet,
		"/api/v1/tables/"+table+"/rows", params, nil, &page)
	if err != nil {
		return nil, err
	}
	return &page, nil
}

// IterRows calls fn for every matching row, paging automatically
// (keyset cursor when the server provides one, offset fallback
// for old servers). Returning an error from fn stops iteration.
func (c *Client) IterRows(ctx context.Context, table string,
	opts *ListOptions, fn func(Row) error) error {
	if opts == nil {
		opts = &ListOptions{}
	}
	pageOpts := *opts
	if pageOpts.Limit == 0 {
		pageOpts.Limit = maxLimit
	}
	for {
		page, err := c.ListRows(ctx, table, &pageOpts)
		if err != nil {
			return err
		}
		for _, row := range page.Rows {
			if err := fn(row); err != nil {
				return err
			}
		}
		if len(page.Rows) == 0 {
			return nil
		}
		if page.NextCursor != nil && *page.NextCursor != "" {
			pageOpts.Cursor = *page.NextCursor
			pageOpts.Offset = 0
			continue
		}
		if page.NextCursor != nil {
			return nil // server says: no more pages
		}
		pageOpts.Offset += len(page.Rows)
		if page.Total != nil && pageOpts.Offset >= *page.Total {
			return nil
		}
		if len(page.Rows) < pageOpts.Limit {
			return nil
		}
	}
}

// GetRow returns one row by id. Another owner's row is
// *NotFoundError, same as a missing one (IDOR defence).
func (c *Client) GetRow(ctx context.Context, table string, rowID any) (Row, error) {
	if err := checkTable(table); err != nil {
		return nil, err
	}
	id, err := checkID(rowID, "row id")
	if err != nil {
		return nil, err
	}
	var data struct {
		Row Row `json:"row"`
	}
	err = c.requestJSON(ctx, http.MethodGet,
		"/api/v1/tables/"+table+"/rows/"+id, nil, nil, &data)
	return data.Row, err
}

// InsertRow inserts one row and returns it as stored.
func (c *Client) InsertRow(ctx context.Context, table string,
	values map[string]any) (Row, error) {
	if err := checkTable(table); err != nil {
		return nil, err
	}
	if values == nil {
		return nil, validationErrorf("values khali nahi ho sakta")
	}
	var data struct {
		Row Row `json:"row"`
	}
	err := c.requestJSON(ctx, http.MethodPost,
		"/api/v1/tables/"+table+"/rows", nil, values, &data)
	return data.Row, err
}

// UpdateRow patches one row and returns it as stored.
func (c *Client) UpdateRow(ctx context.Context, table string, rowID any,
	values map[string]any) (Row, error) {
	if err := checkTable(table); err != nil {
		return nil, err
	}
	if len(values) == 0 {
		return nil, validationErrorf("values non-empty hona chahiye")
	}
	id, err := checkID(rowID, "row id")
	if err != nil {
		return nil, err
	}
	var data struct {
		Row Row `json:"row"`
	}
	err = c.requestJSON(ctx, http.MethodPatch,
		"/api/v1/tables/"+table+"/rows/"+id, nil, values, &data)
	return data.Row, err
}

// DeleteRow deletes one row. A restrict reference from another
// row refuses with a generic error (no table/owner leak); an
// admin force-delete path exists server-side (Task 148).
func (c *Client) DeleteRow(ctx context.Context, table string, rowID any) (map[string]any, error) {
	if err := checkTable(table); err != nil {
		return nil, err
	}
	id, err := checkID(rowID, "row id")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.requestJSON(ctx, http.MethodDelete,
		"/api/v1/tables/"+table+"/rows/"+id, nil, nil, &out)
	return out, err
}

// --- reference options / Hindi search / CSV (Tasks 110/111/95/103) --

// ReferenceOptionsOptions controls ReferenceOptions.
type ReferenceOptionsOptions struct {
	// Query is a literal substring over the visible label/id.
	Query string
	// Limit 0 means 100; allowed 1..500.
	Limit int
	// Selected pins the current value first, only if visible.
	Selected *int
}

// ReferenceOptions returns picker options for a reference column
// (Task 110/116): {"options": [{"id", "label"}], "total",
// "truncated", ...} — only rows visible to you under the target
// table's rules; hidden columns are never searched or shown. API
// keys need read scope on this table (and, server-side, the
// target table).
func (c *Client) ReferenceOptions(ctx context.Context, table, column string,
	opts *ReferenceOptionsOptions) (map[string]any, error) {
	if err := checkTable(table); err != nil {
		return nil, err
	}
	if !tableNameRe.MatchString(column) {
		return nil, validationErrorf("invalid column name %q", column)
	}
	if opts == nil {
		opts = &ReferenceOptionsOptions{}
	}
	limit := opts.Limit
	if limit == 0 {
		limit = 100
	}
	if limit < 1 || limit > 500 {
		return nil, validationErrorf("limit 1..500 ho, mila %d", limit)
	}
	params := url.Values{}
	params.Set("limit", strconv.Itoa(limit))
	if opts.Query != "" {
		params.Set("q", opts.Query)
	}
	if opts.Selected != nil {
		if *opts.Selected < 1 {
			return nil, validationErrorf("selected positive int ho")
		}
		params.Set("selected", strconv.Itoa(*opts.Selected))
	}
	var out map[string]any
	err := c.requestJSON(ctx, http.MethodGet,
		"/api/v1/tables/"+table+"/reference-options/"+column,
		params, nil, &out)
	return out, err
}

// SearchHi is Hindi-samajhkar khoj (Task 111): forgiving search
// where किताब also finds पुस्तक/kitab/book and क़िला/किला fold
// together — only in this mode; exact OpSearch/OpContains keep
// nukta distinctions. opts may carry sort/limit/offset/cursor
// and extra filters.
func (c *Client) SearchHi(ctx context.Context, table, column, term string,
	opts *ListOptions) (*Page, error) {
	if strings.TrimSpace(term) == "" {
		return nil, validationErrorf(
			"search_hi ko asal shabd chahiye / term is required")
	}
	if opts == nil {
		opts = &ListOptions{}
	}
	merged := *opts
	merged.Filters = append(
		[]Filter{{Column: column, Op: OpSearchHi, Value: term}},
		opts.Filters...)
	return c.ListRows(ctx, table, &merged)
}

// PreviewCSVImport dry-runs a CSV import (Task 95): the .csv must
// already be in your upload jail (UploadFile first). It returns
// the plan {"headers", "mapping", "total_rows", "valid_count",
// "errors", "error_count", "warnings", "sample", ...} — nothing
// is written. mapping maps CSV header -> column name (nil value
// ignores the header); a nil mapping uses exact-name suggestions.
func (c *Client) PreviewCSVImport(ctx context.Context, table, fileID string,
	mapping map[string]any) (map[string]any, error) {
	if err := checkTable(table); err != nil {
		return nil, err
	}
	body := map[string]any{"file_id": fileID}
	if mapping != nil {
		body["mapping"] = mapping
	}
	var data struct {
		Import map[string]any `json:"import"`
	}
	err := c.requestJSON(ctx, http.MethodPost,
		"/api/v1/tables/"+table+"/import/preview", nil, body, &data)
	return data.Import, err
}

// ImportCSV imports a jailed .csv (Task 95). mode is
// "all_or_nothing" (default when empty: any row error imports
// nothing) or "skip_errors". Rows belong to you; hidden columns
// cannot be imported. It returns the plan plus imported /
// imported_ids.
func (c *Client) ImportCSV(ctx context.Context, table, fileID string,
	mapping map[string]any, mode string) (map[string]any, error) {
	if err := checkTable(table); err != nil {
		return nil, err
	}
	if mode == "" {
		mode = "all_or_nothing"
	}
	if mode != "all_or_nothing" && mode != "skip_errors" {
		return nil, validationErrorf("mode all_or_nothing ya skip_errors ho")
	}
	body := map[string]any{"file_id": fileID, "mode": mode}
	if mapping != nil {
		body["mapping"] = mapping
	}
	var data struct {
		Import map[string]any `json:"import"`
	}
	err := c.requestJSON(ctx, http.MethodPost,
		"/api/v1/tables/"+table+"/import", nil, body, &data)
	return data.Import, err
}

// ImportCSVBytes uploads CSV bytes and imports them in one call
// (filename must end .csv). With previewOnly it uploads and
// dry-runs only. The uploaded file stays in your jail afterwards.
func (c *Client) ImportCSVBytes(ctx context.Context, table, filename string,
	content []byte, mapping map[string]any, mode string,
	previewOnly bool) (map[string]any, error) {
	if filename == "" {
		filename = "import.csv"
	}
	record, err := c.UploadFile(ctx, filename, content)
	if err != nil {
		return nil, err
	}
	fileID, _ := record["id"].(string)
	if fileID == "" {
		return nil, &ProtocolError{&Error{
			MessageEn: "upload response mein file id nahi aaya",
		}}
	}
	if previewOnly {
		return c.PreviewCSVImport(ctx, table, fileID, mapping)
	}
	return c.ImportCSV(ctx, table, fileID, mapping, mode)
}

// CSVExport is one formula-safe CSV export (Task 103).
// Truncation (10,000-row / 16 MiB caps) is reported, never
// silent. Hidden columns are never exported to members;
// owner-only rules apply.
type CSVExport struct {
	Body         []byte
	Text         string
	Filename     string
	ExportedRows *int
	TotalRows    *int
	Truncated    bool
}

// ExportCSV downloads the table as formula-safe CSV.
func (c *Client) ExportCSV(ctx context.Context, table string) (*CSVExport, error) {
	if err := checkTable(table); err != nil {
		return nil, err
	}
	raw, header, err := c.requestRaw(ctx, http.MethodGet,
		"/api/v1/tables/"+table+"/export.csv", nil, nil, "")
	if err != nil {
		return nil, err
	}
	intHeader := func(name string) *int {
		if value, err := strconv.Atoi(header.Get(name)); err == nil {
			return &value
		}
		return nil
	}
	filename := table + ".csv"
	if match := regexp.MustCompile(`filename="([^"]+)"`).
		FindStringSubmatch(header.Get("Content-Disposition")); match != nil {
		filename = match[1]
	}
	return &CSVExport{
		Body:         raw,
		Text:         strings.TrimPrefix(string(raw), "\ufeff"),
		Filename:     filename,
		ExportedRows: intHeader("X-GharBase-Exported-Rows"),
		TotalRows:    intHeader("X-GharBase-Total-Rows"),
		Truncated: strings.EqualFold(
			header.Get("X-GharBase-Truncated"), "true"),
	}, nil
}

// --- webhooks admin (Task 117; admin session only) -----------------

// ListWebhooks returns {"webhooks": [...], "counts": {...}} —
// secrets and payloads are never listed. Admin session only; API
// keys cannot manage webhooks.
func (c *Client) ListWebhooks(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.requestJSON(ctx, http.MethodGet, "/api/v1/webhooks", nil, nil, &out)
	return out, err
}

// WebhookSpec describes a webhook endpoint to create. URL must be
// public HTTPS (SSRF rules server-side: private/loopback/metadata
// targets are refused). Payloads carry only id + configured
// Fields; hidden columns never leave, even if configured.
type WebhookSpec struct {
	Name   string
	URL    string
	Events []string
	Tables []string
	Fields []string
}

// CreateWebhook creates an endpoint (admin) and returns
// {"webhook", "signing_secret", "warning_*"} — the secret is
// shown exactly once; copy it now, never log it.
func (c *Client) CreateWebhook(ctx context.Context, spec WebhookSpec) (map[string]any, error) {
	body := map[string]any{"name": spec.Name, "url": spec.URL}
	if spec.Events != nil {
		body["events"] = spec.Events
	}
	if spec.Tables != nil {
		body["tables"] = spec.Tables
	}
	if spec.Fields != nil {
		body["fields"] = spec.Fields
	}
	var out map[string]any
	err := c.requestJSON(ctx, http.MethodPost, "/api/v1/webhooks", nil, body, &out)
	return out, err
}

// GetWebhook returns {"webhook", "deliveries"} for one endpoint.
func (c *Client) GetWebhook(ctx context.Context, webhookID any) (map[string]any, error) {
	id, err := checkID(webhookID, "webhook id")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.requestJSON(ctx, http.MethodGet, "/api/v1/webhooks/"+id,
		nil, nil, &out)
	return out, err
}

// UpdateWebhook patches name/url/events/tables/fields/enabled
// (admin). Unknown keys are refused client-side.
func (c *Client) UpdateWebhook(ctx context.Context, webhookID any,
	changes map[string]any) (map[string]any, error) {
	allowed := map[string]bool{
		"name": true, "url": true, "events": true,
		"tables": true, "fields": true, "enabled": true,
	}
	if len(changes) == 0 {
		return nil, validationErrorf("changes khali nahi ho sakta")
	}
	for key := range changes {
		if !allowed[key] {
			return nil, validationErrorf(
				"update_webhook key %q allowed nahi hai", key)
		}
	}
	id, err := checkID(webhookID, "webhook id")
	if err != nil {
		return nil, err
	}
	var data struct {
		Webhook map[string]any `json:"webhook"`
	}
	err = c.requestJSON(ctx, http.MethodPatch, "/api/v1/webhooks/"+id,
		nil, changes, &data)
	return data.Webhook, err
}

// DeleteWebhook deletes one endpoint (admin).
func (c *Client) DeleteWebhook(ctx context.Context, webhookID any) (map[string]any, error) {
	id, err := checkID(webhookID, "webhook id")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.requestJSON(ctx, http.MethodDelete, "/api/v1/webhooks/"+id,
		nil, nil, &out)
	return out, err
}

// RotateWebhookSecret issues a new signing secret, shown once;
// the old one stops immediately.
func (c *Client) RotateWebhookSecret(ctx context.Context, webhookID any) (map[string]any, error) {
	id, err := checkID(webhookID, "webhook id")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.requestJSON(ctx, http.MethodPost,
		"/api/v1/webhooks/"+id+"/rotate-secret", nil, map[string]any{}, &out)
	return out, err
}

// TestWebhook enqueues a test delivery and makes one bounded
// attempt now; it returns {"delivery": {...}} (failures stay
// queued). On an enabled endpoint this is a real delivery
// attempt to the configured URL.
func (c *Client) TestWebhook(ctx context.Context, webhookID any) (map[string]any, error) {
	id, err := checkID(webhookID, "webhook id")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.requestJSON(ctx, http.MethodPost,
		"/api/v1/webhooks/"+id+"/test", nil, map[string]any{}, &out)
	return out, err
}

// --- files ---------------------------------------------------------

// Server extension allowlist (storage.py); checked client-side so
// the error is clear before uploading bytes.
var allowedExts = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
	".webp": true, ".pdf": true, ".txt": true, ".csv": true,
	".md": true, ".zip": true, ".docx": true, ".xlsx": true,
}

var unsafeFilenameChars = regexp.MustCompile(`[\r\n"\\/]`)

// UploadFile uploads one file and returns the file record
// {id, ...}. Wire format (server contract, Task 35): raw bytes
// as the body of POST /api/v1/files?filename=<name> — NOT
// multipart. The server re-checks extension + magic bytes and
// quotas; the filename extension must be in the allowlist
// (png/jpg/gif/webp/pdf/txt/csv/md/zip/docx/xlsx).
func (c *Client) UploadFile(ctx context.Context, filename string,
	content []byte) (map[string]any, error) {
	safeName := strings.TrimSpace(unsafeFilenameChars.ReplaceAllString(filename, "_"))
	ext := strings.ToLower(path.Ext(safeName))
	if !allowedExts[ext] {
		return nil, validationErrorf(
			"filename extension %q allowed nahi hai; "+
				"chalega: png/jpg/jpeg/gif/webp/pdf/txt/csv/md/zip/docx/xlsx",
			ext)
	}
	params := url.Values{}
	params.Set("filename", safeName)
	raw, _, err := c.requestRaw(ctx, http.MethodPost, "/api/v1/files",
		params, bytes.NewReader(content), "application/octet-stream")
	if err != nil {
		return nil, err
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil || env.OK == nil || !*env.OK {
		return nil, &ProtocolError{&Error{
			MessageEn: "Upload response JSON envelope nahi hai",
		}}
	}
	c.captureAuth(env.Data)
	var data struct {
		File map[string]any `json:"file"`
	}
	dec := json.NewDecoder(bytes.NewReader(env.Data))
	dec.UseNumber()
	if err := dec.Decode(&data); err != nil || data.File == nil {
		var flat map[string]any
		dec = json.NewDecoder(bytes.NewReader(env.Data))
		dec.UseNumber()
		if err := dec.Decode(&flat); err != nil {
			return nil, &ProtocolError{&Error{
				MessageEn: "Upload data decode nahi hua",
			}}
		}
		return flat, nil
	}
	return data.File, nil
}

// UploadFileFromPath uploads a local file; filename defaults to
// the path's base name.
func (c *Client) UploadFileFromPath(ctx context.Context, filePath string) (map[string]any, error) {
	content, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}
	return c.UploadFile(ctx, filepath.Base(filePath), content)
}

// FilePage is one ListFiles result. Total is nil until the
// server sends it (known gap, Task 35) — never faked.
type FilePage struct {
	Files  []map[string]any `json:"files"`
	Limit  *int             `json:"limit"`
	Offset *int             `json:"offset"`
	Total  *int             `json:"total"`
}

// ListFiles lists my files. limit 0 means 50.
func (c *Client) ListFiles(ctx context.Context, limit, offset int) (*FilePage, error) {
	if limit == 0 {
		limit = 50
	}
	if limit < 1 || limit > maxLimit {
		return nil, validationErrorf("limit 1..%d ho, mila %d", maxLimit, limit)
	}
	if offset < 0 {
		return nil, validationErrorf("offset negative nahi ho sakta")
	}
	params := url.Values{}
	params.Set("offset", strconv.Itoa(offset))
	params.Set("limit", strconv.Itoa(limit))
	var page FilePage
	if err := c.requestJSON(ctx, http.MethodGet, "/api/v1/files",
		params, nil, &page); err != nil {
		return nil, err
	}
	if page.Limit == nil {
		page.Limit = &limit
	}
	if page.Offset == nil {
		page.Offset = &offset
	}
	return &page, nil
}

// DownloadFile returns the raw bytes of one file.
func (c *Client) DownloadFile(ctx context.Context, fileID any) ([]byte, error) {
	id, err := checkID(fileID, "file id")
	if err != nil {
		return nil, err
	}
	raw, _, err := c.requestRaw(ctx, http.MethodGet,
		"/api/v1/files/"+id, nil, nil, "")
	return raw, err
}

// DownloadTo downloads into dest and returns the path written.
func (c *Client) DownloadTo(ctx context.Context, fileID any, dest string) (string, error) {
	content, err := c.DownloadFile(ctx, fileID)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(dest, content, 0o600); err != nil {
		return "", err
	}
	return dest, nil
}

// DeleteFile deletes one of my files.
func (c *Client) DeleteFile(ctx context.Context, fileID any) (map[string]any, error) {
	id, err := checkID(fileID, "file id")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.requestJSON(ctx, http.MethodDelete, "/api/v1/files/"+id,
		nil, nil, &out)
	return out, err
}

// --- realtime (SSE) ------------------------------------------------

// Subscribe streams realtime events from
// GET /api/v1/events?table=<table> (server contract, Task 35;
// table is required — the server has no all-tables stream).
// Events are row.created / row.updated / row.deleted with
// Data = {"table": ..., "row": {...}}. Heartbeat comment frames
// are skipped. Cancel ctx to close the connection; the channel
// then closes. The stream is long-lived: the client's request
// timeout does not apply, ctx is the bound.
func (c *Client) Subscribe(ctx context.Context, table string) (<-chan Event, error) {
	if err := checkTable(table); err != nil {
		return nil, err
	}
	params := url.Values{}
	params.Set("table", table)
	req, err := c.newRequest(ctx, http.MethodGet, "/api/v1/events", params, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	// Long-lived stream: clone the client without the request
	// timeout so a slow dukaan day does not cut realtime.
	streamClient := *c.httpClient
	streamClient.Timeout = 0
	resp, err := streamClient.Do(req)
	if err != nil {
		return nil, &NetworkError{&Error{
			MessageEn: fmt.Sprintf(
				"GharBase server tak nahi pahunch paye / cannot reach %s: %v",
				c.baseURL, err),
			MessageHinglish: "GharBase server tak nahi pahunch paye. " +
				"Server chal raha hai kya, ye check karo.",
		}}
	}
	c.storeCookies(resp)
	if resp.StatusCode >= 400 {
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		var env envelope
		_ = json.Unmarshal(raw, &env)
		return nil, errorFromEnvelope(
			resp.StatusCode, env.Error, resp.Header.Get("Retry-After"))
	}
	events := make(chan Event, 16)
	go func() {
		defer close(events)
		defer resp.Body.Close()
		parseSSE(ctx, resp.Body, events)
	}()
	return events, nil
}

// parseSSE parses an SSE byte stream (spec: fields, comments,
// multi-line data:, blank line dispatches; a trailing event
// without a final blank line is dropped).
func parseSSE(ctx context.Context, body io.Reader, out chan<- Event) {
	reader := bufio.NewReaderSize(body, 64*1024)
	name := "message"
	var dataLines []string
	id := ""
	var retry *int
	dispatch := func() bool {
		if len(dataLines) == 0 && name == "message" {
			return true
		}
		text := strings.Join(dataLines, "\n")
		var data any
		if text != "" {
			dec := json.NewDecoder(strings.NewReader(text))
			dec.UseNumber()
			if err := dec.Decode(&data); err != nil {
				data = text
			}
		}
		select {
		case out <- Event{Name: name, Data: data, ID: id, Retry: retry}:
			return true
		case <-ctx.Done():
			return false
		}
	}
	for {
		line, err := reader.ReadString('\n')
		line = strings.TrimRight(line, "\r\n")
		switch {
		case line == "":
			if !dispatch() {
				return
			}
			name, dataLines, retry = "message", nil, nil
		case strings.HasPrefix(line, ":"):
			// heartbeat comment
		default:
			field, value, _ := strings.Cut(line, ":")
			value = strings.TrimPrefix(value, " ")
			switch field {
			case "data":
				dataLines = append(dataLines, value)
			case "event":
				if value != "" {
					name = value
				} else {
					name = "message"
				}
			case "id":
				if !strings.ContainsRune(value, '\x00') {
					id = value
				}
			case "retry":
				if secs, convErr := strconv.Atoi(value); convErr == nil {
					retry = &secs
				}
			}
		}
		if err != nil {
			return
		}
	}
}
