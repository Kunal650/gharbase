/**
 * GharBase JavaScript SDK — Task 19 of "10,000 Agents, Ek Cloud".
 *
 * Zero dependencies. Works in modern browsers and Node.js 18+ (global fetch).
 * Licence: MIT (project licence; see repo root when published).
 *
 * Server contract (canonical app, live-verified Wave 5 Task 35):
 *   Every JSON response uses the envelope
 *     { "ok": true,  "data": ... }
 *     { "ok": false, "error": { "code", "message_en",
 *                               "message_hinglish" } }
 *   (Server sends no message_hi yet — Task 38 gap; this SDK preserves
 *   it automatically if it appears.)
 *   Auth: GET  /api/v1/setup/status, POST /api/v1/setup
 *         POST /api/v1/auth/login {email,password}
 *         POST /api/v1/auth/login/mfa {challenge_token,code} (Task 92)
 *         POST /api/v1/auth/logout, GET /api/v1/auth/me
 *   Tables: GET|POST /api/v1/tables, GET /api/v1/tables/{table},
 *         PATCH /api/v1/tables/{table}/permissions
 *   Rows: GET|POST   /api/v1/tables/{table}/rows
 *         GET|PATCH|DELETE /api/v1/tables/{table}/rows/{id}
 *         list query: limit, offset, sort,
 *                     filter=column:operator:<JSON value> (repeatable)
 *   Files: POST /api/v1/files?filename={name}  (RAW bytes body)
 *          GET  /api/v1/files?limit&offset
 *          GET  /api/v1/files/{id}   (binary, not enveloped)
 *          DELETE /api/v1/files/{id}
 *   Reference: GET /api/v1/tables/{table}/reference-options/{column}
 *   CSV: POST .../import[/preview] {file_id,mapping,mode},
 *        GET .../export.csv (formula-safe, truncation headers)
 *   Webhooks (admin): GET|POST /api/v1/webhooks,
 *        GET|PATCH|DELETE /api/v1/webhooks/{id},
 *        POST .../rotate-secret, POST .../test
 *   Realtime: GET /api/v1/events?table={table}  (Server-Sent Events;
 *          events row.created / row.updated / row.deleted)
 *
 * Auth model (Task 35): session cookie + CSRF token. MFA accounts
 * (Task 92): login() throws MfaRequiredError carrying the challenge
 * token (no session exists yet) unless {mfaCode} / {mfaCodeProvider}
 * completes the second step in the same call; completeMfaLogin()
 * finishes it manually. setup()/login()
 * capture the Set-Cookie (Node cookie jar; in the browser the HttpOnly
 * cookie rides via credentials:"include") and the csrf_token from the
 * response body; every mutating request sends X-CSRF-Token. Pass
 * `token` to resume a session token (sent as the gb_session cookie;
 * CSRF is then fetched lazily via /auth/me). `apiKey` is sent as
 * Authorization: Bearer <redacted> on table routes only (Task 33 server
 * contract; other routes answer 403 api_key_not_allowed_here).
 */

// ---------------------------------------------------------------- errors

/** Base class for every error this SDK throws on purpose. */
export class GharBaseError extends Error {
  constructor(message, { code = "gharbase_error", status = 0, messageHi = null,
    messageHinglish = null, messageEn = null, details = null,
    requestId = null, cause = undefined } = {}) {
    super(message, cause !== undefined ? { cause } : undefined);
    this.name = new.target.name;
    this.code = code;
    this.status = status;
    // Hindi/Hinglish/English server messages are preserved verbatim.
    this.messageHi = messageHi;
    this.messageHinglish = messageHinglish;
    this.messageEn = messageEn;
    this.details = details;
    this.requestId = requestId;
  }
}

export class ValidationError extends GharBaseError {}   // 400 / 422, or client-side
export class AuthError extends GharBaseError {}         // 401 — login chahiye
/** Password accepted, session NOT minted yet (Task 92/102). The
 *  server answered HTTP 200 with mfa_required and a short-lived
 *  (5-minute), attempt-capped challengeToken. This is not a login:
 *  no session exists until completeMfaLogin(challengeToken, code)
 *  succeeds. Treat challengeToken like a password — never log it.
 *  expiresAt is epoch seconds. */
export class MfaRequiredError extends AuthError {
  constructor(message, opts = {}) {
    super(message, { code: "mfa_required", status: 200, ...opts });
    this.challengeToken = opts.challengeToken ?? null;
    this.expiresAt = opts.expiresAt ?? null;
  }
}
export class PermissionError extends GharBaseError {}   // 403 — ijazat nahi
export class NotFoundError extends GharBaseError {}     // 404
export class ConflictError extends GharBaseError {}     // 409 (e.g. unique column)
export class PayloadTooLargeError extends GharBaseError {} // 413 / 431
export class RateLimitError extends GharBaseError {     // 429
  constructor(message, opts = {}) {
    super(message, opts);
    this.retryAfterSeconds = opts.retryAfterSeconds ?? null;
  }
}
export class ServerError extends GharBaseError {}       // 5xx
export class NetworkError extends GharBaseError {}      // fetch itself failed
export class TimeoutError extends NetworkError {}       // our timeout fired
export class ProtocolError extends GharBaseError {}     // bad envelope / bad JSON

const ERROR_CLASS_BY_STATUS = new Map([
  [400, ValidationError], [405, ValidationError], [415, ValidationError],
  [422, ValidationError],
  [401, AuthError], [403, PermissionError], [404, NotFoundError],
  [409, ConflictError], [413, PayloadTooLargeError],
  [431, PayloadTooLargeError], [429, RateLimitError],
]);

function errorFromEnvelope(status, error, headers) {
  const e = (error && typeof error === "object") ? error : {};
  const messageHi = e.message_hi ?? null;
  const messageHinglish = e.message_hinglish ?? null;
  const messageEn = e.message_en ?? e.message ?? null;
  const message = messageHi || messageHinglish || messageEn
    || `GharBase request failed (HTTP ${status})`;
  const Cls = ERROR_CLASS_BY_STATUS.get(status)
    || (status >= 500 ? ServerError : GharBaseError);
  const opts = {
    code: e.code || `http_${status}`,
    status,
    messageHi, messageHinglish, messageEn,
    details: e.details ?? null,
    requestId: headers?.get?.("x-request-id") ?? e.request_id ?? null,
  };
  if (Cls === RateLimitError) {
    opts.retryAfterSeconds = parseRetryAfter(headers?.get?.("retry-after"))
      ?? e.retry_after_seconds ?? null;
  }
  return new Cls(message, opts);
}

function parseRetryAfter(value) {
  if (!value) return null;
  const seconds = Number(value);
  if (Number.isFinite(seconds)) return Math.max(0, seconds);
  const when = Date.parse(value);
  if (!Number.isNaN(when)) return Math.max(0, Math.round((when - Date.now()) / 1000));
  return null;
}

// ------------------------------------------------------------ validation

// Same identifier allowlist as the server table API (Task 12).
const TABLE_RE = /^[a-z][a-z0-9_]{0,62}$/;
const FILTER_OPERATORS = new Set(
  ["eq", "ne", "gt", "gte", "lt", "lte", "contains", "search", "search_hi", "in", "is_null"]);
// Server storage allowlist (checked client-side for a clear error).
const ALLOWED_FILE_EXTS = new Set([".png", ".jpg", ".jpeg", ".gif",
  ".webp", ".pdf", ".txt", ".csv", ".md", ".zip", ".docx", ".xlsx"]);

function checkTableName(table) {
  if (typeof table !== "string" || !TABLE_RE.test(table)) {
    throw new ValidationError(
      `Table ka naam sahi nahi hai: ${JSON.stringify(table)} ` +
      `(chhote akshar, ank aur _ hi chalenge, pehla akshar letter ho)`,
      { code: "invalid_table_name" });
  }
  return table;
}

function checkRowId(id) {
  if (id === null || id === undefined || String(id) === "") {
    throw new ValidationError("Row id khali nahi ho sakta / row id is required",
      { code: "invalid_row_id" });
  }
  return encodeURIComponent(String(id));
}

function checkPagination({ limit, offset } = {}) {
  const out = {};
  if (limit !== undefined) {
    if (!Number.isInteger(limit) || limit < 1) {
      throw new ValidationError("limit 1 ya usse bada poora ank ho / limit must be a positive integer",
        { code: "invalid_pagination" });
    }
    out.limit = Math.min(limit, 100); // server hard cap (Task 12); clamp, don't surprise
  }
  if (offset !== undefined) {
    if (!Number.isInteger(offset) || offset < 0) {
      throw new ValidationError("offset 0 ya usse bada poora ank ho / offset must be a non-negative integer",
        { code: "invalid_pagination" });
    }
    out.offset = offset;
  }
  return out;
}

/**
 * Normalise filters to ["column:operator:value", ...].
 * Accepted shapes:
 *   [["balance", "gte", 100], ["name", "contains", "Ram"]]
 *   [{ column: "balance", operator: "gte", value: 100 }]
 *   { balance: { gte: 100 }, name: "Ram" }        // shorthand, eq implied
 * Values are JSON-encoded (server parses JSON, falls back to raw):
 * `in` takes an array, `is_null` a boolean, strings keep their type.
 */
export function encodeFilters(filters) {
  if (filters === undefined || filters === null) return [];
  let triples;
  if (Array.isArray(filters)) {
    triples = filters.map((f) => Array.isArray(f)
      ? f
      : [f?.column, f?.operator ?? f?.op, f?.value]);
  } else if (typeof filters === "object") {
    triples = [];
    for (const [column, cond] of Object.entries(filters)) {
      if (cond && typeof cond === "object" && !Array.isArray(cond)) {
        for (const [operator, value] of Object.entries(cond)) {
          triples.push([column, operator, value]);
        }
      } else {
        triples.push([column, "eq", cond]);
      }
    }
  } else {
    throw new ValidationError("filters array ya object ho / filters must be an array or object",
      { code: "invalid_filter" });
  }
  return triples.map(([column, operator, value]) => {
    if (typeof column !== "string" || !TABLE_RE.test(column)) {
      throw new ValidationError(`Filter column sahi nahi hai: ${JSON.stringify(column)}`,
        { code: "invalid_filter" });
    }
    if (!FILTER_OPERATORS.has(operator)) {
      throw new ValidationError(
        `Filter operator sahi nahi hai: ${JSON.stringify(operator)} ` +
        `(chalega: ${[...FILTER_OPERATORS].join(", ")})`,
        { code: "invalid_filter" });
    }
    if (operator === "in"
        && (!Array.isArray(value) || value.length === 0)) {
      throw new ValidationError("in filter ko khali-na-hone-wali array chahiye / in needs a non-empty array",
        { code: "invalid_filter" });
    }
    if (operator !== "is_null" && (value === null || value === undefined)) {
      throw new ValidationError("Filter value khali hai; khali check ke liye is_null use karo",
        { code: "invalid_filter" });
    }
    const encoded = operator === "is_null"
      ? (value ? "true" : "false")
      : JSON.stringify(value);
    return `${column}:${operator}:${encoded}`;
  });
}

// -------------------------------------------------------------- SSE parse

/**
 * Incremental Server-Sent Events frame parser (spec-shaped, no deps).
 * Feed it string chunks of any size; it returns complete events:
 *   { id, event, data, retry }  — data is JSON-parsed when possible,
 *   otherwise the raw string. Heartbeat/comment lines (": ...") are skipped.
 */
export class SSEParser {
  #buffer = "";
  #dataLines = [];
  #event = null;
  #id = null;
  #retry = null;

  push(chunk) {
    this.#buffer += chunk;
    const events = [];
    let idx;
    // Lines end with \n, \r\n or a lone \r. Only consume a trailing \r
    // once we know the next char (it might be half of \r\n split in two).
    while ((idx = this.#buffer.search(/\r\n|\n|\r/)) !== -1) {
      const sepLen = this.#buffer.startsWith("\r\n", idx) ? 2 : 1;
      if (this.#buffer[idx] === "\r" && idx + 1 === this.#buffer.length) break;
      const line = this.#buffer.slice(0, idx);
      this.#buffer = this.#buffer.slice(idx + sepLen);
      const ev = this.#line(line);
      if (ev) events.push(ev);
    }
    return events;
  }

  /** Flush at end of stream: dispatch a final event without trailing blank line. */
  end() {
    const events = [];
    if (this.#buffer) {
      const ev = this.#line(this.#buffer.replace(/\r$/, ""));
      if (ev) events.push(ev);
      this.#buffer = "";
    }
    const ev = this.#dispatch();
    if (ev) events.push(ev);
    return events;
  }

  #line(line) {
    if (line === "") return this.#dispatch();          // blank line = dispatch
    if (line.startsWith(":")) return null;              // heartbeat / comment
    const colon = line.indexOf(":");
    const field = colon === -1 ? line : line.slice(0, colon);
    let value = colon === -1 ? "" : line.slice(colon + 1);
    if (value.startsWith(" ")) value = value.slice(1);  // one leading space stripped
    switch (field) {
      case "data": this.#dataLines.push(value); break;
      case "event": this.#event = value; break;
      case "id": if (!value.includes("\0")) this.#id = value; break;
      case "retry": {
        const n = Number.parseInt(value, 10);
        if (Number.isInteger(n) && n >= 0) this.#retry = n;
        break;
      }
      default: break; // unknown fields ignored, per SSE spec
    }
    return null;
  }

  #dispatch() {
    if (this.#dataLines.length === 0 && this.#event === null) {
      this.#retry = null;
      return null;
    }
    const raw = this.#dataLines.join("\n");
    let data = raw;
    if (raw) {
      try { data = JSON.parse(raw); } catch { /* keep raw string */ }
    }
    const ev = {
      id: this.#id,
      event: this.#event || "message",
      data,
      retry: this.#retry,
    };
    this.#dataLines = [];
    this.#event = null;
    this.#retry = null;
    // #id persists across events (Last-Event-ID semantics).
    return ev;
  }
}

/** Parse a complete SSE text block into events (convenience over SSEParser). */
export function parseSSE(text) {
  const parser = new SSEParser();
  return [...parser.push(String(text).replace(/^\uFEFF/, "")), ...parser.end()];
}

// ----------------------------------------------------------------- client

export class GharBaseClient {
  /**
   * @param {object} [options]
   * @param {string} [options.baseUrl=""]  e.g. "http://127.0.0.1:8765".
   *   Empty = same origin (browser). Node needs an absolute URL.
   * @param {string} [options.token]   Session token to resume (sent as
   *   the gb_session cookie; CSRF fetched lazily via /auth/me).
   * @param {string} [options.apiKey]  Sent as Authorization: Bearer
   *   on table routes only; scopes enforced server-side (Task 33).
   * @param {Function} [options.fetch] Custom fetch (tests, proxies).
   * @param {string} [options.credentials="include"] fetch credentials mode.
   * @param {number} [options.timeoutMs=30000] Per-request timeout; 0 = none.
   * @param {object} [options.headers] Extra headers on every request.
   */
  constructor(options = {}) {
    const {
      baseUrl = "", token = null, apiKey = null,
      fetch: fetchImpl = globalThis.fetch,
      credentials = "include", timeoutMs = 30_000, headers = {},
    } = options;
    if (typeof fetchImpl !== "function") {
      throw new ValidationError(
        "fetch nahi mila — browser ya Node 18+ chahiye / fetch is required (browser or Node 18+)",
        { code: "fetch_missing" });
    }
    this.baseUrl = String(baseUrl).replace(/\/+$/, "");
    this._fetch = fetchImpl;
    this._credentials = credentials;
    this._timeoutMs = timeoutMs;
    this._extraHeaders = { ...headers };
    this._token = token;
    this._apiKey = apiKey;
    this._cookies = new Map();      // Node cookie jar (browser: HttpOnly)
    if (token) this._cookies.set("gb_session", token);
    this._csrfToken = null;
    /** Current user object after login()/me(), else null. */
    this.user = null;

    this.auth = {
      setup: (email, password, setupToken, opts) =>
        this.setup(email, password, setupToken, opts),
      setupStatus: (opts) => this.setupStatus(opts),
      login: (email, password, opts) => this.login(email, password, opts),
      completeMfaLogin: (challengeToken, code, opts) =>
        this.completeMfaLogin(challengeToken, code, opts),
      loginMfa: (challengeToken, code, opts) =>
        this.completeMfaLogin(challengeToken, code, opts),
      logout: (opts) => this.logout(opts),
      me: (opts) => this.me(opts),
    };
    this.tables = {
      list: (opts) => this.listTables(opts),
      create: (name, columns, opts) => this.createTable(name, columns, opts),
      describe: (name, opts) => this.describeTable(name, opts),
      setPermissions: (name, perms, opts) =>
        this.setTablePermissions(name, perms, opts),
    };
    this.files = {
      upload: (file, opts) => this._uploadFile(file, opts),
      list: (opts) => this._listFiles(opts),
      download: (id, opts) => this._downloadFile(id, opts),
      delete: (id, opts) => this._deleteFile(id, opts),
    };
    this.realtime = {
      subscribe: (target, onEvent, opts) => this.subscribe(target, onEvent, opts),
    };
    this.webhooks = {
      list: (opts) => this.listWebhooks(opts),
      create: (name, url, cfg, opts) => this.createWebhook(name, url, cfg, opts),
      get: (id, opts) => this.getWebhook(id, opts),
      update: (id, changes, opts) => this.updateWebhook(id, changes, opts),
      delete: (id, opts) => this.deleteWebhook(id, opts),
      rotateSecret: (id, opts) => this.rotateWebhookSecret(id, opts),
      test: (id, opts) => this.testWebhook(id, opts),
    };
  }

  /** In-memory session token, if any (never persisted by the SDK). */
  get token() { return this._token; }
  setToken(token) {
    this._token = token || null;
    if (token) this._cookies.set("gb_session", token);
    else this._cookies.delete("gb_session");
  }

  // ---------------------------------------------------------- auth

  async health(opts = {}) {
    return this._request("GET", "/api/v1/health", { ...opts });
  }

  async setupStatus(opts = {}) {
    return this._request("GET", "/api/v1/setup/status", { ...opts });
  }

  /** Create the first admin with the one-time setup token the server
   *  prints on its console; logs the new admin in. Returns user. */
  async setup(email, password, setupToken, opts = {}) {
    if (!email || !password || !setupToken) {
      throw new ValidationError("Email, password aur setup token teeno chahiye / email, password and setup token are required",
        { code: "invalid_setup_shape" });
    }
    const data = await this._request("POST", "/api/v1/setup",
      { body: { email, password, setup_token: setupToken }, ...opts });
    this._captureAuth(data);
    return this.user;
  }

  _clearAuthState() {
    this._token = null;
    this._cookies.clear();
    this._csrfToken = null;
    this.user = null;
  }

  static _checkMfaCode(code) {
    if (typeof code === "number" && Number.isInteger(code)) {
      code = String(code).padStart(6, "0");
    }
    if (typeof code !== "string" || !code.trim()) {
      throw new ValidationError("MFA code khali nahi ho sakta / MFA code is required",
        { code: "invalid_mfa_code_shape" });
    }
    return code.trim();
  }

  /**
   * Log in. Returns the login data ({user, csrf_token}).
   * MFA accounts (Task 92): the password step alone mints NO
   * session. Without a code this throws MfaRequiredError
   * (.challengeToken, .expiresAt; local auth state is cleared so
   * no stale session can be mistaken for this login) and the
   * caller finishes with completeMfaLogin(). Or pass
   * { mfaCode } (TOTP/recovery code, used only if the server
   * asks) or { mfaCodeProvider } — (async) callable receiving
   * {challengeToken, expiresAt, messageHi, messageHinglish} and
   * returning the code (returning null/"" re-throws
   * MfaRequiredError with the same challenge). No bypass: a
   * session exists only after the server accepts step two.
   * Audit3 L2: any login attempt (after client-side validation)
   * first drops local auth state, so a FAILED account-switch
   * login cannot leave the old session answering me() as the old
   * user. Note (browser): a pre-existing HttpOnly cookie from an
   * earlier session still cannot be cleared client-side; only a
   * server clear-cookie on the login/mfa_required response can
   * close that (server-side, pending) -- logout() first if
   * switching accounts in a browser.
   */
  async login(email, password, opts = {}) {
    if (!email || !password) {
      throw new ValidationError("Email aur password dono chahiye / email and password are required",
        { code: "invalid_credentials_shape" });
    }
    const { mfaCode = null, mfaCodeProvider = null, ...requestOpts } = opts;
    if (mfaCode !== null && mfaCodeProvider !== null) {
      throw new ValidationError("mfaCode ya mfaCodeProvider, dono nahi / pass one",
        { code: "invalid_mfa_code_shape" });
    }
    let code = mfaCode !== null
      ? GharBaseClient._checkMfaCode(mfaCode) : null;
    if (mfaCodeProvider !== null && typeof mfaCodeProvider !== "function") {
      throw new ValidationError("mfaCodeProvider function hona chahiye",
        { code: "invalid_mfa_code_shape" });
    }
    this._clearAuthState();
    const data = await this._request("POST", "/api/v1/auth/login",
      { body: { email, password }, ...requestOpts });
    if (data && typeof data === "object" && data.mfa_required) {
      const challengeToken = data.challenge_token;
      if (typeof challengeToken !== "string" || !challengeToken) {
        throw new ProtocolError(
          "Server ne mfa_required bheja par challenge_token nahi",
          { code: "bad_envelope", status: 200 });
      }
      // No session was minted; drop stale local auth (Node jar /
      // token / user) so it cannot pose as this pending login.
      this._clearAuthState();
      const required = new MfaRequiredError(
        data.message_hi || data.message_hinglish
          || "Password sahi hai. Ab authenticator app ka code dalo.",
        { challengeToken, expiresAt: data.expires_at ?? null,
          messageHi: data.message_hi ?? null,
          messageHinglish: data.message_hinglish ?? null,
          messageEn: "Password accepted; MFA code required." });
      if (code === null && mfaCodeProvider !== null) {
        code = await mfaCodeProvider({
          challengeToken, expiresAt: data.expires_at ?? null,
          messageHi: data.message_hi ?? null,
          messageHinglish: data.message_hinglish ?? null,
        });
        if (code === null || code === undefined
            || (typeof code === "string" && !code.trim())) {
          throw required;
        }
        code = GharBaseClient._checkMfaCode(code);
      }
      if (code === null) throw required;
      return this.completeMfaLogin(challengeToken, code, requestOpts);
    }
    this._captureAuth(data);
    return data;
  }

  /**
   * Second login step (Task 92): challenge + TOTP/recovery code
   * -> session. Returns login data ({user, csrf_token}); cookie
   * (Node jar) / browser cookie + CSRF are captured. Wrong,
   * expired or burned challenge throws AuthError
   * (code "mfa_invalid"); no session is minted. The challenge is
   * short-lived and attempt-capped server-side — after it dies,
   * start again from login().
   */
  async completeMfaLogin(challengeToken, code, opts = {}) {
    if (typeof challengeToken !== "string" || !challengeToken.trim()) {
      throw new ValidationError(
        "challengeToken khali nahi ho sakta / challengeToken is required",
        { code: "invalid_mfa_code_shape" });
    }
    const checked = GharBaseClient._checkMfaCode(code);
    this._clearAuthState();
    const data = await this._request("POST", "/api/v1/auth/login/mfa",
      { body: { challenge_token: challengeToken.trim(), code: checked },
        ...opts });
    this._captureAuth(data);
    return data;
  }

  /** Short alias, same second step. */
  async loginMfa(challengeToken, code, opts = {}) {
    return this.completeMfaLogin(challengeToken, code, opts);
  }

  async logout(opts = {}) {
    try {
      return await this._request("POST", "/api/v1/auth/logout", { ...opts });
    } finally {
      // Local state is cleared even if the server call fails; the error
      // still propagates so the caller knows the server session may live.
      this._token = null;
      this._cookies.clear();
      this._csrfToken = null;
      this.user = null;
    }
  }

  async me(opts = {}) {
    const data = await this._request("GET", "/api/v1/auth/me", { ...opts });
    this._captureAuth(data);
    return this.user;
  }

  _captureAuth(data) {
    if (data && typeof data === "object") {
      if (data.csrf_token) this._csrfToken = data.csrf_token;
      if (data.user) this.user = data.user;
      const token = data.token ?? data.session_token ?? null;
      if (token) this.setToken(token);
    }
  }

  async _ensureCsrf() {
    // Mutations need X-CSRF-Token. Known after setup/login/me; after a
    // token resume (or browser cookie session) fetch it once via me().
    if (this._csrfToken) return;
    try { await this.me(); } catch { /* real request surfaces error */ }
  }

  // ---------------------------------------------------------- table admin

  async listTables(opts = {}) {
    const data = await this._request("GET", "/api/v1/tables", { ...opts });
    return data?.tables ?? data;
  }

  /** Admin: create a table. columns: [{name, type, required?, unique?}]
   *  with server types text/int/real/bool/datetime/json. */
  async createTable(name, columns, opts = {}) {
    checkTableName(name);
    const data = await this._request("POST", "/api/v1/tables",
      { body: { name, columns }, ...opts });
    return data?.table ?? data;
  }

  async describeTable(name, opts = {}) {
    checkTableName(name);
    const data = await this._request("GET",
      `/api/v1/tables/${name}`, { ...opts });
    return data?.table ?? data;
  }

  async setTablePermissions(name, { readRule, writeRule, ownerOnly } = {},
                            opts = {}) {
    checkTableName(name);
    const body = {};
    if (readRule !== undefined) body.read_rule = readRule;
    if (writeRule !== undefined) body.write_rule = writeRule;
    if (ownerOnly !== undefined) body.owner_only = ownerOnly;
    const data = await this._request("PATCH",
      `/api/v1/tables/${name}/permissions`, { body, ...opts });
    return data?.table ?? data;
  }

  // ---------------------------------------------------------- tables

  /**
   * Row operations for one table:
   *   const grahak = client.table("grahak");
   *   await grahak.list({ filters: { balance: { gte: 100 } }, sort: "-balance", limit: 50, offset: 0 });
   *   await grahak.create({ name: "Ram", balance: 500 });
   *   await grahak.get(id); await grahak.update(id, { balance: 750 });
   *   await grahak.delete(id);
   *   for await (const row of grahak.listAll({ pageSize: 100 })) { ... }
   */
  table(name) {
    checkTableName(name);
    const base = `/api/v1/tables/${name}/rows`;
    const client = this;
    return {
      name,
      async list({ filters, sort, limit, offset, cursor, ...opts } = {}) {
        if (cursor !== undefined && offset) {
          throw new ValidationError("offset ya cursor, dono nahi / pass either offset or cursor");
        }
        const query = { ...checkPagination({ limit, offset }) };
        if (cursor !== undefined) query.cursor = String(cursor);
        if (sort !== undefined) query.sort = String(sort);
        query.filter = encodeFilters(filters);
        return client._request("GET", base, { query, ...opts });
      },
      async *listAll({ pageSize = 100, filters, sort, ...opts } = {}) {
        // Keyset cursor when the server provides one (deep pages stay
        // index seeks); offset fallback for old servers.
        let offset = 0;
        let cursor;
        for (;;) {
          const page = await this.list(
            { filters, sort, limit: pageSize, offset, cursor, ...opts });
          const rows = page?.rows ?? [];
          yield* rows;
          if (rows.length === 0) return;
          if (page?.next_cursor) { cursor = page.next_cursor; offset = 0; continue; }
          if (page && "next_cursor" in page) return;
          offset += rows.length;
          if (offset >= (page?.total ?? offset)) return;
        }
      },
      async get(id, opts = {}) {
        const data = await client._request("GET",
          `${base}/${checkRowId(id)}`, { ...opts });
        return data?.row ?? data;
      },
      async create(row, opts = {}) {
        const data = await client._request("POST", base,
          { body: row, ...opts });
        return data?.row ?? data;
      },
      async update(id, patch, opts = {}) {
        const data = await client._request("PATCH",
          `${base}/${checkRowId(id)}`, { body: patch, ...opts });
        return data?.row ?? data;
      },
      async delete(id, opts = {}) {
        return client._request("DELETE", `${base}/${checkRowId(id)}`, { ...opts });
      },
      /** Picker options for a reference column (Task 110/116). */
      referenceOptions(column, opts = {}) {
        return client.referenceOptions(name, column, opts);
      },
      /** Hindi-samajhkar khoj (Task 111) on one text column. */
      searchHi(column, term, opts = {}) {
        return client.searchHi(name, column, term, opts);
      },
      previewCsvImport(fileId, opts = {}) {
        return client.previewCsvImport(name, fileId, opts);
      },
      importCsv(fileId, opts = {}) {
        return client.importCsv(name, fileId, opts);
      },
      importCsvFile(source, opts = {}) {
        return client.importCsvFile(name, source, opts);
      },
      exportCsv(opts = {}) {
        return client.exportCsv(name, opts);
      },
    };
  }


  // ------------------------------------- reference / Hindi search / CSV

  /**
   * Picker options for a `reference` column (Task 110/116):
   * {options:[{id,label}], total, truncated, ...} — only rows
   * visible to you; hidden columns never searched/shown.
   * {query} literal substring over visible label/id; {selected}
   * pins the current value first only if visible too.
   */
  async referenceOptions(table, column, { query, limit = 100, selected, ...opts } = {}) {
    checkTableName(table);
    if (typeof column !== "string" || !TABLE_RE.test(column)) {
      throw new ValidationError(`Column ka naam sahi nahi hai: ${JSON.stringify(column)}`,
        { code: "invalid_column_name" });
    }
    if (!Number.isInteger(limit) || limit < 1 || limit > 500) {
      throw new ValidationError("limit 1..500 ka poora ank ho", { code: "invalid_pagination" });
    }
    if (selected !== undefined && (!Number.isInteger(selected) || selected < 1)) {
      throw new ValidationError("selected positive poora ank ho", { code: "invalid_selected" });
    }
    const q = { limit };
    if (query) q.q = String(query);
    if (selected !== undefined) q.selected = selected;
    return this._request("GET",
      `/api/v1/tables/${table}/reference-options/${column}`,
      { query: q, ...opts });
  }

  /**
   * Hindi-samajhkar khoj (Task 111): forgiving search — किताब also
   * finds पुस्तक/kitab/book, क़िला/किला fold together, only in
   * this mode. Exact `search`/`contains` keep nukta distinctions.
   * Extra list options ({sort, limit, offset, cursor, filters})
   * pass through; or use filters [[column,"search_hi",term]].
   */
  async searchHi(table, column, term, { filters, ...listOpts } = {}) {
    checkTableName(table);
    if (typeof term !== "string" || !term.trim()) {
      throw new ValidationError("searchHi ko asal shabd chahiye / term is required",
        { code: "invalid_filter" });
    }
    return this.table(table).list({
      filters: [[column, "search_hi", term], ...(filters ?? [])],
      ...listOpts,
    });
  }

  /** CSV import dry-run (Task 95): .csv already in your upload
   *  jail. Returns the plan {headers, mapping, total_rows,
   *  valid_count, errors, error_count, warnings, sample, ...};
   *  nothing is written. {mapping}: header -> column|null. */
  async previewCsvImport(table, fileId, { mapping, ...opts } = {}) {
    checkTableName(table);
    const body = { file_id: fileId };
    if (mapping !== undefined) body.mapping = mapping;
    const data = await this._request("POST",
      `/api/v1/tables/${table}/import/preview`, { body, ...opts });
    return data?.import ?? data;
  }

  /** Import a jailed .csv. mode "all_or_nothing" (default) or
   *  "skip_errors". Rows belong to you; hidden columns cannot be
   *  imported. Returns plan + {imported, imported_ids}. */
  async importCsv(table, fileId, { mapping, mode = "all_or_nothing", ...opts } = {}) {
    checkTableName(table);
    if (!["all_or_nothing", "skip_errors"].includes(mode)) {
      throw new ValidationError("mode all_or_nothing ya skip_errors ho",
        { code: "invalid_import_mode" });
    }
    const body = { file_id: fileId, mode };
    if (mapping !== undefined) body.mapping = mapping;
    const data = await this._request("POST",
      `/api/v1/tables/${table}/import`, { body, ...opts });
    return data?.import ?? data;
  }

  /** Upload + import in one call. source: Blob/File/{blob,name}/
   *  Uint8Array/ArrayBuffer (filename must end .csv).
   *  {previewOnly:true} uploads and dry-runs only. */
  async importCsvFile(table, source, { filename = "import.csv", mapping, mode, previewOnly = false, ...opts } = {}) {
    const record = await this.files.upload(source, { filename, ...opts });
    if (previewOnly) return this.previewCsvImport(table, record.id, { mapping, ...opts });
    return this.importCsv(table, record.id, { mapping, mode, ...opts });
  }

  /**
   * Formula-safe CSV export (Task 103). Returns {blob, text,
   * filename, exportedRows, totalRows, truncated} — truncation
   * (10,000-row / 16 MiB caps) is reported, never silent.
   * Hidden columns never exported to members.
   */
  async exportCsv(table, opts = {}) {
    checkTableName(table);
    const res = await this._rawFetch("GET",
      `/api/v1/tables/${table}/export.csv`, opts);
    if (!res.ok) throw await this._errorFromResponse(res);
    const blob = await res.blob();
    const intHeader = (name) => {
      const v = Number.parseInt(res.headers.get(name), 10);
      return Number.isInteger(v) ? v : null;
    };
    return {
      blob,
      text: (await blob.text()).replace(/^\uFEFF/, ""),
      filename: filenameFromDisposition(
        res.headers.get("content-disposition")) ?? `${table}.csv`,
      exportedRows: intHeader("x-gharbase-exported-rows"),
      totalRows: intHeader("x-gharbase-total-rows"),
      truncated: (res.headers.get("x-gharbase-truncated") ?? "")
        .toLowerCase() === "true",
    };
  }

  // ------------------------------------- webhooks admin (Task 117)

  /** {webhooks, counts}; secrets/payloads never listed.
   *  Admin session only — API keys cannot manage webhooks. */
  async listWebhooks(opts = {}) {
    return this._request("GET", "/api/v1/webhooks", { ...opts });
  }

  /**
   * Create a webhook endpoint (admin). url must be public HTTPS
   * (SSRF rules server-side). Returns {webhook, signing_secret,
   * warning_*} — secret shown exactly once; copy it now, never
   * log it. Payloads carry only id + configured fields; hidden
   * columns never leave, even if configured.
   */
  async createWebhook(name, url, { events, tables, fields } = {}, opts = {}) {
    const body = { name, url };
    if (events !== undefined) body.events = events;
    if (tables !== undefined) body.tables = tables;
    if (fields !== undefined) body.fields = fields;
    return this._request("POST", "/api/v1/webhooks", { body, ...opts });
  }

  /** {webhook, deliveries} for one endpoint (admin). */
  async getWebhook(id, opts = {}) {
    return this._request("GET", `/api/v1/webhooks/${checkRowId(id)}`, { ...opts });
  }

  /** Patch name/url/events/tables/fields/enabled (admin). */
  async updateWebhook(id, changes = {}, opts = {}) {
    const allowed = new Set(["name", "url", "events", "tables", "fields", "enabled"]);
    const keys = Object.keys(changes);
    if (!keys.length || keys.some((k) => !allowed.has(k))) {
      throw new ValidationError(
        `updateWebhook keys ${[...allowed].join(", ")} mein se hon`,
        { code: "invalid_webhook_change" });
    }
    const data = await this._request("PATCH",
      `/api/v1/webhooks/${checkRowId(id)}`, { body: changes, ...opts });
    return data?.webhook ?? data;
  }

  async deleteWebhook(id, opts = {}) {
    return this._request("DELETE", `/api/v1/webhooks/${checkRowId(id)}`, { ...opts });
  }

  /** New signing secret, shown once; old stops immediately. */
  async rotateWebhookSecret(id, opts = {}) {
    return this._request("POST",
      `/api/v1/webhooks/${checkRowId(id)}/rotate-secret`, { body: {}, ...opts });
  }

  /** Enqueue test delivery + one bounded attempt now. */
  async testWebhook(id, opts = {}) {
    return this._request("POST",
      `/api/v1/webhooks/${checkRowId(id)}/test`, { body: {}, ...opts });
  }

  // ---------------------------------------------------------- files

  async _uploadFile(file, { filename, ...opts } = {}) {
    // Server contract (Task 35): RAW bytes body, filename in query —
    // not multipart. Extension must be in the server allowlist.
    let bytes, name = filename, contentType = "application/octet-stream";
    if (file && typeof file === "object" && "blob" in file) {
      bytes = new Uint8Array(await file.blob.arrayBuffer());
      name = name ?? file.name;
      contentType = file.blob.type || contentType;
    } else if (typeof Blob !== "undefined" && file instanceof Blob) {
      bytes = new Uint8Array(await file.arrayBuffer());
      name = name ?? file.name;
      contentType = file.type || contentType;
    } else if (file instanceof Uint8Array) {
      bytes = file;
    } else if (file instanceof ArrayBuffer) {
      bytes = new Uint8Array(file);
    } else {
      throw new ValidationError(
        "File Blob/File, {blob,name}, Uint8Array ya ArrayBuffer ho / unsupported file input",
        { code: "invalid_file" });
    }
    const safeName = String(name ?? "").replace(/[\r\n"\\/]/g, "_").trim();
    const ext = (safeName.match(/\.[^.]+$/)?.[0] ?? "").toLowerCase();
    if (!ALLOWED_FILE_EXTS.has(ext)) {
      throw new ValidationError(
        `Filename extension ${ext || "(none)"} allowed nahi hai; chalega: ` +
        `${[...ALLOWED_FILE_EXTS].join(", ")} — filename: "note.txt" jaisa naam do`,
        { code: "invalid_file" });
    }
    const data = await this._request("POST", "/api/v1/files", {
      rawBody: bytes, query: { filename: safeName },
      headers: { "Content-Type": contentType }, ...opts,
    });
    return data?.file ?? data;
  }

  async _listFiles({ limit, offset, ...opts } = {}) {
    const page = checkPagination({ limit, offset });
    const data = await this._request("GET", "/api/v1/files",
      { query: page, ...opts });
    // Server gap (Task 35): only {files} comes back, no total.
    // Echo limit/offset; total stays null, never faked.
    if (data && typeof data === "object") {
      data.limit = data.limit ?? page.limit ?? null;
      data.offset = data.offset ?? page.offset ?? 0;
      data.total = data.total ?? null;
    }
    return data;
  }

  /**
   * Download a file. Returns { blob, contentType, filename, size }.
   * In the browser: URL.createObjectURL(blob). In Node:
   * Buffer.from(await blob.arrayBuffer()).
   */
  async _downloadFile(id, opts = {}) {
    const res = await this._rawFetch("GET",
      `/api/v1/files/${checkRowId(id)}`, opts);
    if (!res.ok) throw await this._errorFromResponse(res);
    const blob = await res.blob();
    return {
      blob,
      contentType: res.headers.get("content-type"),
      filename: filenameFromDisposition(res.headers.get("content-disposition")),
      size: blob.size,
    };
  }

  async _deleteFile(id, opts = {}) {
    return this._request("DELETE", `/api/v1/files/${checkRowId(id)}`, { ...opts });
  }

  // ---------------------------------------------------------- realtime

  /**
   * Subscribe to realtime events for a table ({ table } or name).
   * Server has no topic/all-tables stream (Task 35).
   * Uses fetch streaming (not EventSource) so Bearer auth works in Node too.
   *
   *   const sub = client.subscribe("grahak", (ev) => console.log(ev.event, ev.data),
   *     { onError: (err) => console.warn(err.message) });
   *   sub.close();            // stop
   *   await sub.done;         // resolves when the stream finally ends
   *
   * Options: reconnect (default true), maxReconnects (default 10),
   * reconnectDelayMs (default 1000, doubles up to 30s; server `retry:`
   * hint honoured), onError, onOpen. Auth/permission errors (401/403)
   * are never retried — they end the subscription and reject `done`.
   */
  subscribe(target, onEvent, options = {}) {
    if (typeof onEvent !== "function") {
      throw new ValidationError("onEvent function chahiye / onEvent callback is required",
        { code: "invalid_subscribe" });
    }
    const query = {};
    if (typeof target === "string") query.table = checkTableName(target);
    else if (target && typeof target === "object" && target.table) query.table = checkTableName(target.table);
    else throw new ValidationError("Table ka naam do / pass a table name (server has no topic stream)",
      { code: "invalid_subscribe" });

    const {
      reconnect = true, maxReconnects = 10, reconnectDelayMs = 1000,
      onError = null, onOpen = null, signal: outerSignal = null,
    } = options;

    const controller = new AbortController();
    const onOuterAbort = () => controller.abort(outerSignal?.reason);
    if (outerSignal) {
      if (outerSignal.aborted) controller.abort(outerSignal.reason);
      else outerSignal.addEventListener("abort", onOuterAbort, { once: true });
    }

    let lastEventId = null;
    let closed = false;

    const run = async () => {
      let attempt = 0;
      let delay = reconnectDelayMs;
      for (;;) {
        try {
          const headers = { Accept: "text/event-stream" };
          if (lastEventId !== null) headers["Last-Event-ID"] = lastEventId;
          const res = await this._rawFetch("GET", "/api/v1/events",
            { query, headers, signal: controller.signal, timeoutMs: 0 });
          if (!res.ok) throw await this._errorFromResponse(res);
          if (!res.body) {
            throw new ProtocolError("Realtime stream khali hai / empty realtime stream",
              { code: "empty_stream", status: res.status });
          }
          attempt = 0;
          delay = reconnectDelayMs;
          onOpen?.();
          const parser = new SSEParser();
          const decoder = new TextDecoder();
          let firstChunk = true;
          for await (const chunk of res.body) {
            let text = typeof chunk === "string"
              ? chunk : decoder.decode(chunk, { stream: true });
            if (firstChunk) { text = text.replace(/^\uFEFF/, ""); firstChunk = false; }
            for (const ev of parser.push(text)) {
              if (ev.id !== null) lastEventId = ev.id;
              if (ev.retry !== null) delay = ev.retry;
              onEvent(ev);
            }
          }
          for (const ev of parser.end()) {
            if (ev.id !== null) lastEventId = ev.id;
            onEvent(ev);
          }
          if (closed || controller.signal.aborted) return;
          throw new NetworkError("Realtime connection band ho gaya / realtime stream ended",
            { code: "stream_ended" });
        } catch (err) {
          if (closed || controller.signal.aborted) return;
          const fatal = err instanceof AuthError || err instanceof PermissionError
            || err instanceof NotFoundError || err instanceof ValidationError;
          if (fatal || !reconnect || attempt >= maxReconnects) throw err;
          attempt += 1;
          onError?.(err, attempt);
          await sleep(delay, controller.signal);
          delay = Math.min(delay * 2, 30_000);
        }
      }
    };

    const done = run().finally(() => {
      if (outerSignal) outerSignal.removeEventListener("abort", onOuterAbort);
    });
    // Avoid unhandled rejection if caller never awaits `done` but uses
    // onError/close. Awaiting `done` still surfaces the error.
    done.catch(() => {});

    return {
      close() { closed = true; controller.abort(); },
      get closed() { return closed; },
      get lastEventId() { return lastEventId; },
      done,
    };
  }

  // ---------------------------------------------------------- plumbing

  async _request(method, path, { body, rawBody, query, headers, signal, timeoutMs } = {}) {
    const mutating = ["POST", "PATCH", "PUT", "DELETE"].includes(method)
      && path !== "/api/v1/auth/login"
      && path !== "/api/v1/auth/login/mfa" && path !== "/api/v1/setup";
    if (mutating) await this._ensureCsrf();
    const res = await this._rawFetch(method, path,
      { body, rawBody, query, headers, signal, timeoutMs });
    const text = await res.text();
    let payload = null;
    if (text) {
      try { payload = JSON.parse(text); } catch {
        if (!res.ok) {
          throw errorFromEnvelope(res.status, null, res.headers);
        }
        throw new ProtocolError(
          "Server ka jawab JSON nahi hai / server response is not JSON",
          { code: "bad_json", status: res.status,
            requestId: res.headers.get("x-request-id") });
      }
    }
    if (payload && typeof payload === "object" && "ok" in payload) {
      if (payload.ok) return payload.data ?? null;
      throw errorFromEnvelope(res.status, payload.error, res.headers);
    }
    if (!res.ok) throw errorFromEnvelope(res.status, null, res.headers);
    if (payload === null) return null; // e.g. 204 No Content
    throw new ProtocolError(
      "Server ka jawab envelope me nahi hai / response is missing the {ok,data} envelope",
      { code: "bad_envelope", status: res.status,
        requestId: res.headers.get("x-request-id") });
  }

  _storeCookies(headers) {
    for (const raw of parseSetCookies(headers)) {
      const [first, ...attrs] = String(raw).split(";");
      const eq = first.indexOf("=");
      if (eq === -1) continue;
      const name = first.slice(0, eq).trim();
      const value = first.slice(eq + 1).trim();
      const expired = !value || attrs.some(
        (a) => a.trim().toLowerCase().replace(/\s/g, "") === "max-age=0");
      if (!name) continue;
      if (expired) this._cookies.delete(name);
      else this._cookies.set(name, value);
      if (name === "gb_session" || name === "__Host-gb_session") {
        this._token = expired ? null : value;
      }
    }
  }

  async _errorFromResponse(res) {
    let payload = null;
    try { payload = JSON.parse(await res.text()); } catch { /* not JSON */ }
    return errorFromEnvelope(res.status, payload?.error ?? null, res.headers);
  }

  async _rawFetch(method, path, { body, rawBody, query, headers = {}, signal, timeoutMs } = {}) {
    const url = this.baseUrl + path + buildQuery(query);
    const finalHeaders = { Accept: "application/json", ...this._extraHeaders, ...headers };
    if (this._cookies.size && !hasHeader(finalHeaders, "cookie")) {
      finalHeaders.Cookie = [...this._cookies.entries()]
        .map(([k, v]) => `${k}=${v}`).join("; ");
    }
    // Task 41 merge: server accepts keys ONLY as Authorization: Bearer
    // and ONLY on table routes (else 403 api_key_not_allowed_here).
    if (this._apiKey && String(path).startsWith("/api/v1/tables")
        && !hasHeader(finalHeaders, "authorization")) {
      finalHeaders.Authorization = `Bearer ${this._apiKey}`;
    }
    if (this._csrfToken && !hasHeader(finalHeaders, "x-csrf-token")) {
      finalHeaders["X-CSRF-Token"] = this._csrfToken;
    }
    // Keep-alive is safe to reuse: the server drains or cleanly closes
    // after an error raised before the body is read (Task 42 fix, merged
    // Task 49). The old per-request Connection: close workaround from
    // Task 35 is gone; conformance re-checks this on every run.
    let payload;
    if (rawBody !== undefined) {
      payload = rawBody;
    } else if (body !== undefined) {
      if (!hasHeader(finalHeaders, "content-type")) {
        finalHeaders["Content-Type"] = "application/json";
      }
      payload = JSON.stringify(body);
    }

    const limit = timeoutMs ?? this._timeoutMs;
    let timer = null;
    let timedOut = false;
    let effectiveSignal = signal;
    if (limit > 0) {
      const controller = new AbortController();
      const onAbort = () => controller.abort(signal?.reason);
      if (signal) {
        if (signal.aborted) controller.abort(signal.reason);
        else signal.addEventListener("abort", onAbort, { once: true });
      }
      timer = setTimeout(() => { timedOut = true; controller.abort(); }, limit);
      effectiveSignal = controller.signal;
      effectiveSignal.addEventListener("abort",
        () => signal?.removeEventListener("abort", onAbort), { once: true });
    }

    try {
      const res = await this._fetch(url, {
        method,
        headers: finalHeaders,
        body: payload,
        credentials: this._credentials,
        signal: effectiveSignal,
      });
      this._storeCookies(res.headers);
      return res;
    } catch (err) {
      if (timedOut) {
        throw new TimeoutError(
          `Server ne ${limit}ms me jawab nahi diya / request timed out after ${limit}ms`,
          { code: "timeout", cause: err });
      }
      if (signal?.aborted) throw err; // caller's own abort: pass through untouched
      if (err?.name === "AbortError") throw err;
      throw new NetworkError(
        "Server se sampark nahi ho paya / could not reach the GharBase server",
        { code: "network_error", cause: err });
    } finally {
      if (timer) clearTimeout(timer);
    }
  }
}

// Node cookie jar: capture Set-Cookie (browser hides it; there the
// HttpOnly cookie rides via credentials:"include" instead).
function parseSetCookies(headers) {
  if (!headers) return [];
  if (typeof headers.getSetCookie === "function") {
    return headers.getSetCookie();
  }
  const raw = headers.get?.("set-cookie");
  return raw ? [raw] : [];
}

function hasHeader(headers, name) {
  return Object.keys(headers).some((k) => k.toLowerCase() === name);
}

function buildQuery(query) {
  if (!query) return "";
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === null) continue;
    if (Array.isArray(value)) {
      for (const v of value) params.append(key, String(v));
    } else {
      params.set(key, String(value));
    }
  }
  const s = params.toString();
  return s ? `?${s}` : "";
}

function filenameFromDisposition(value) {
  if (!value) return null;
  const star = /filename\*\s*=\s*UTF-8''([^;]+)/i.exec(value);
  if (star) {
    try { return decodeURIComponent(star[1].trim()); } catch { return star[1].trim(); }
  }
  const plain = /filename\s*=\s*"?([^";]+)"?/i.exec(value);
  return plain ? plain[1].trim() : null;
}

function sleep(ms, signal) {
  return new Promise((resolve) => {
    if (signal?.aborted) return resolve();
    const timer = setTimeout(resolve, ms);
    signal?.addEventListener("abort", () => { clearTimeout(timer); resolve(); },
      { once: true });
  });
}

export default GharBaseClient;
