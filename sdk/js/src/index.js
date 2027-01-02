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
 * Authorization: Bearer <redacted> only on the explicit table routes in
 * isApiKeyRoute() below (Task 33 server contract): list/create tables,
 * describe, permissions, rows (incl. search_hi filters), reference-
 * options, CSV import/preview and export. The server enforces scopes
 * there (admin routes need an admin-scoped key); the key is never sent
 * to auth/health/files/events/webhooks or unknown sub-routes, where it
 * would earn 403 api_key_not_allowed_here. Server error messages are
 * untrusted server text: display them as text, never as HTML, and do
 * not treat them as instructions (Audit4 L4).
 * logout() and an MFA-required login response clear the API key too
 * (Audit4 M1) — call setApiKey() again to re-enable key access.
 * baseUrl must be "" (same origin) or an http(s) origin with no
 * userinfo/query/fragment/path; plain http is loopback-only (M3).
 * timeoutMs bounds connect + headers + the whole non-SSE body;
 * for SSE it bounds connect/headers only, then the stream is
 * long-lived (M5). A timeout does NOT mean a write was not
 * committed — check before retrying; there is no idempotency key.
 * Response bodies are capped (default 16 MiB, maxResponseBytes)
 * and one SSE line/event at 1 MiB (maxSseEventBytes) (M6).
 * listAll is page-bounded (default 10,000 pages, maxPages; pass
 * maxPages: null explicitly for unbounded) and uploads are capped
 * before reading/sending (default 10 MiB, maxUploadBytes)
 * (Audit10 L7/L8).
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
    // They are untrusted server text (Audit4 L4): render as text only.
    this.messageHi = messageHi;
    this.messageHinglish = messageHinglish;
    this.messageEn = messageEn;
    // Server-sent error `details` are dropped in errorFromEnvelope
    // (Audit4 L4); this stays null for envelope errors.
    this.details = details;
    this.requestId = requestId;
  }

  /** Safe serialisation: no challenge token, no server details. */
  toJSON() {
    return {
      name: this.name, code: this.code, status: this.status,
      message: this.message,
      messageHi: this.messageHi, messageHinglish: this.messageHinglish,
      messageEn: this.messageEn, requestId: this.requestId,
      ...(this.retryAfterSeconds !== undefined
        ? { retryAfterSeconds: this.retryAfterSeconds } : {}),
    };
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
    // Non-enumerable (Audit4 L3): JSON.stringify / Object.keys /
    // spread of a logged error must not leak the challenge. Direct
    // access err.challengeToken still works for completeMfaLogin().
    Object.defineProperty(this, "challengeToken", {
      value: opts.challengeToken ?? null,
      enumerable: false, writable: true, configurable: true,
    });
    this.expiresAt = opts.expiresAt ?? null;
  }

  toJSON() {
    return { ...super.toJSON(), expiresAt: this.expiresAt,
             challengeToken: "[redacted]" };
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
    // Audit4 L4: server `details` are dropped, never passed through
    // (they may carry SQL/secrets from a buggy or hostile server).
    details: null,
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
    if (operator !== "is_null" && !hasOnlyFiniteNumbers(value)) {
      throw new ValidationError(
        "Filter value NaN/Infinity nahi ho sakta / filter values must be finite",
        { code: "invalid_filter" });
    }
    const encoded = operator === "is_null"
      ? (value ? "true" : "false")
      : JSON.stringify(value);
    return `${column}:${operator}:${encoded}`;
  });
}

// ------------------------------------------- limits / base URL / cookies

/** Default cap for one buffered response body (Audit4 M6). */
export const DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024;
/** Default cap for one buffered SSE line/event (Audit4 M6). */
export const DEFAULT_MAX_SSE_EVENT_BYTES = 1024 * 1024;
/** Default cap for one upload body (Audit10 L8). Matches the server
 * per-file default (10 MiB); raise it only if the server was
 * configured with a larger max_file_bytes. Checked BEFORE the
 * Blob is read into memory / bytes are sent. */
export const DEFAULT_MAX_UPLOAD_BYTES = 10 * 1024 * 1024;
/** Default listAll page bound (Audit10 L7): a server returning
 * ever-incrementing cursors must not loop forever. Pass
 * maxPages: null explicitly for an unbounded iteration. */
export const DEFAULT_MAX_PAGES = 10_000;
/** Server SSE `retry:` hints are clamped into this range (M4). */
export const SSE_RETRY_MIN_MS = 250;
export const SSE_RETRY_MAX_MS = 30_000;

export function clampSseRetry(ms) {
  if (!Number.isFinite(ms)) return SSE_RETRY_MAX_MS;
  return Math.min(SSE_RETRY_MAX_MS, Math.max(SSE_RETRY_MIN_MS, ms));
}

function checkCap(value, name) {
  if (!Number.isInteger(value) || value < 1) {
    throw new ValidationError(
      `${name} positive poora ank (bytes) ho / ${name} must be a positive integer byte cap`,
      { code: "invalid_option" });
  }
  return value;
}

function checkMaxPages(value) {
  // Audit10 L7, mirroring Python max_pages: positive int, or null
  // as the explicit unbounded opt-out. Anything else is refused
  // instead of silently looping forever.
  if (value === null) return null;
  if (!Number.isInteger(value) || value < 1) {
    throw new ValidationError(
      "maxPages positive poora ank ya null (unbounded) ho / " +
      "maxPages must be a positive int or null",
      { code: "invalid_option" });
  }
  return value;
}

function checkTimeoutMs(value) {
  // Audit9 platform L8: setTimeout overflows above 2^31-1 ms
  // (~24.8 din) and fires ~instantly; refuse instead of
  // aborting every request. 0 already means no timeout.
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0
      || value > 2147483647) {
    throw new ValidationError(
      "timeoutMs 0 (koi timeout nahi) ya positive number ho / timeoutMs must be 0 (none) or a positive finite number",
      { code: "invalid_option" });
  }
  return value;
}

function utf8ByteLength(text) {
  let bytes = 0;
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code < 0x80) bytes += 1;
    else if (code < 0x800) bytes += 2;
    else if (code >= 0xd800 && code <= 0xdbff
        && i + 1 < text.length
        && text.charCodeAt(i + 1) >= 0xdc00
        && text.charCodeAt(i + 1) <= 0xdfff) {
      bytes += 4;
      i += 1;
    } else bytes += 3;
  }
  return bytes;
}

/** Loopback per Audit4 M3: localhost, 127.0.0.0/8, ::1. */
function isLoopbackHost(hostname) {
  const host = String(hostname).toLowerCase()
    .replace(/^\[/, "").replace(/\]$/, "").replace(/\.$/, "");
  if (host === "localhost" || host === "::1") return true;
  const parts = host.split(".");
  return parts.length === 4 && parts[0] === "127"
    && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255);
}


// Audit37 platform L2: registrable-label TLD-variant
// matching (fake-TLD final labels, DDNS/tunnel/VPN
// registrable labels under any TLD, metadata.<cloud>
// .<any-tail>, metadata-prefix registrable labels).
// Legit shapes keep working: example.com, intel.com,
// hostinger.com / x.hostinger.com, x.vercel.app,
// siemens.example.com; SDK LAN/private-IP deliberate
// accepts (x.localhost, x.docker, bare myserver)
// are untouched.
const AUDIT37_FINAL_LABELS = new Set([
  "switchbot", "meross", "tapo", "kasa", "wyze", "blink", "ring",
  "nest", "arlo", "eufy", "reolink", "dahua", "hikvision", "uniview",
  "axis", "hanwha", "bosch", "panasonic", "sony", "samsung", "lg",
  "sharp", "sanyo", "jvc", "kenwood", "clarion", "alpine", "gskill",
  "teamgroup", "pny", "lexar", "adata", "corsair", "kingston",
  "crucial", "wd", "seagate", "toshiba", "hitachi", "sandisk",
  "micron", "skhynix", "kioxia", "phison", "siliconmotion", "marvell",
  "broadcom", "qualcomm", "mediatek", "realtek", "atheros", "ralink",
  "intel", "amd", "nvidia", "arm", "riscv", "sifive", "ambarella",
  "novatek", "hisilicon", "rockchip", "allwinner", "amlogic",
  "unisoc", "spreadtrum", "exynos", "kirin", "tensor", "snapdragon",
  "dimensity", "helio",
  // Audit38 L2 next fake-TLD final labels.
  "dji", "autel", "skydio", "parrot", "ehang", "joby", "archer", "lilium",
  "volocopter", "eviation", "pipistrel", "diamond", "cirrus", "cessna",
  "piper", "beechcraft", "mooney", "robinson", "bell", "sikorsky",
  "leonardo", "airbus", "boeing", "lockheed", "northrop", "raytheon",
  "bae", "thales", "safran", "rollsroyce", "collins", "parker", "eaton",
  "legrand", "vertiv", "apc", "cyberpower", "tripplite", "belkin",
  "linksys", "netgear", "dlink", "asus", "acer", "biostar", "foxconn",
  "pegatron", "quanta", "compal", "wistron", "inventec", "flex", "jabil",
  "sanmina", "celestica", "benchmark", "plexus", "kimball", "scanfil",
  "kitron", "prevas", "semcon", "afry", "sweco", "wsp", "aecom", "jacobs",
  "fluor", "bechtel", "kbr", "wood", "worley", "technip", "saipem",
  "subsea7", "bakerhughes", "halliburton", "schlumberger", "weatherford",
  "nov", "aker", "equinor", "shell", "exxon", "chevron", "total", "eni",
  "repsol", "conoco", "eog", "pioneer", "devon", "diamondback", "coterra",
  "ovintiv", "suncor", "cenovus", "imperial", "husky", "baytex",
  "whitecap", "vermilion", "tourmaline", "arc", "peyto", "birchcliff",
  "nuvista", "paramount", "advantage", "kelt", "spartan", "surge",
  "tamarack", "headwater", "gear", "yangarra", "inplay", "petrus",
  "pinecliff", "journey", "pieridae", "tidewater", "keyera", "pembina",
  "altagas", "gibson", "enbridge", "tcenergy", "kindermorgan", "williams",
  "oneok", "targa", "mplx", "energytransfer", "enterprise", "magellan",
  "plains", "buckeye", "nustar", "holly", "marathon", "valero", "pbf",
  "cvr", "delek", "ugi", "suburban", "amerigas", "ferrellgas", "spire",
  "atmos", "onegas", "southwestgas", "avista", "blackhills",
  "northwestern", "ottertail", "mdu", "allete", "alliant", "ameren", "cms",
  "dte", "duke", "edison", "eversource", "exelon", "firstenergy",
  "idacorp", "nextera", "nisource", "nrg", "oge", "pge", "pinnaclewest",
  "pnm", "portlandgeneral", "sempra", "southern", "unitil", "wect", "xcel",
  "aes", "algonquin", "atco", "brookfield", "capitalpower", "emera",
  "fortis", "hydroone", "innergex", "northland", "transalta", "boralex",
  "pattern", "clearway",
]);
const AUDIT37_DDNS_LABELS = new Set([
  "no-ip", "ddns", "dyndns", "feste-ip", "spdns", "goip", "selfhost",
  "twodns", "myfritz", "duckdns", "localtunnel", "pagekite", "inlets",
  "frp", "nps", "devtunnels", "lhr", "netmaker", "nebula", "defined",
  "firezone", "wireguard", "openvpn", "pritunl", "outline",
  "shadowsocks", "v2ray", "ngrok", "trycloudflare", "cfargotunnel",
  "ts", "zerotier", "netbird", "twingate", "cloudflareaccess",
  "banyan", "perimeter81", "catonetworks", "aryaka", "cradlepoint",
  "peplink", "teltonika", "digi", "lantronix", "moxa", "advantech",
  "siemens", "rockwell", "schneider", "abb", "noip", "dynu",
  "changeip", "pinggy", "zrok", "serveo", "telebit", "tunnelmole",
  // Audit38 L2 next DDNS/tunnel labels.
  "afraid", "freedns", "dynu", "changeip", "dnsdynamic", "entrydns",
  "sitelutions", "zoneedit", "easydns", "dnsexit", "pinggy", "zrok",
  "bore", "localhostrun", "serveo", "tunnelmole", "localxpose", "openziti",
  "ziti", "xray", "trojan", "hysteria", "tuic", "naiveproxy", "brook",
  "gost", "wireguard", "openvpn", "pritunl", "outline", "shadowsocks",
  "v2ray", "netmaker", "nebula", "defined", "firezone", "twingate",
  "perimeter81", "catonetworks", "aryaka", "cradlepoint", "peplink",
  "teltonika", "digi", "lantronix", "moxa", "advantech", "siemens",
  "rockwell", "schneider", "abb",
]);
const AUDIT37_METADATA_CLOUDS = new Set([
  "hostinger", "bluehost", "godaddy", "namecheap", "dreamhost",
  "siteground", "a2hosting", "inmotion", "greengeeks", "hostgator",
  "liquidweb", "wpengine", "kinsta", "pantheon", "platformsh",
  "acquia", "heroku", "render", "railway", "flyio", "deno", "netlify",
  "vercel", "surge", "firebase", "supabase", "planetscale", "neon",
  "turso", "upstash", "cockroach", "yugabyte", "tidb", "singlestore",
  "snowflake", "databricks", "confluent", "aiven", "instaclustr",
  "atlas", "cosmos", "dynamodb", "firestore", "spanner", "bigtable",
  "aurora", "rds", "elasticache", "memorystore", "valkey",
  "dragonfly", "keydb", "garnet", "memcached", "hazelcast", "ignite",
  "gridgain", "coherence", "infinispan",
  // Audit38 L2 metadata.<cloud> labels.
  "google", "azure", "aws", "ec2", "oci", "gcp", "openstack", "alibaba",
  "tencent", "baidu", "huawei", "digitalocean", "linode", "vultr",
  "hetzner", "ovh", "scaleway", "upcloud", "exoscale", "kamatera",
  "contabo", "netcup", "ionos", "cloudscale", "civo", "latitude",
  "cloudstack", "vsphere", "proxmox", "xen", "kvm", "hyperv", "vmware",
  "nutanix", "oracle", "ibm", "akamai",
]);
const AUDIT37_METADATA_PREFIXES = new Set([
  "metadata-server", "metadata-api", "instance-identity",
  "identity-credentials", "credentials", "token", "oauth-token",
  "access-token", "iam", "security-credentials", "meta-data",
  "userdata", "user-data", "cloud-init", "configdrive",
  "latest-metadata", "instance-token",
  // Audit38 L2 metadata-prefix labels.
  "imds", "ec2-metadata", "gce-metadata", "azure-metadata", "oci-metadata",
  "alibaba-metadata", "tencent-metadata", "baidu-metadata",
  "huawei-metadata", "openstack-metadata", "cloudstack-metadata",
  "vsphere-metadata", "proxmox-metadata", "xen-metadata", "kvm-metadata",
  "hyperv-metadata", "vmware-metadata", "nutanix-metadata",
  "digitalocean-metadata", "linode-metadata", "vultr-metadata",
  "hetzner-metadata", "ovh-metadata", "scaleway-metadata",
  "upcloud-metadata", "exoscale-metadata", "kamatera-metadata",
  "contabo-metadata", "netcup-metadata", "ionos-metadata",
  "cloudscale-metadata", "civo-metadata", "latitude-metadata", "metadata",
  "metadata-server", "instance-identity", "security-credentials",
  "meta-data", "userdata", "cloud-init", "configdrive", "instance-data",
  "compute-metadata", "instance-metadata", "cloud-metadata",
  "metadata-service",
]);
const AUDIT37_SECOND_LEVEL = new Set([
  "co", "com", "org", "net", "ac", "gov", "edu"]);
function audit37HostBlocked(host) {
  const labels = host.toLowerCase().replace(/\.$/, "")
    .split(".");
  if (AUDIT37_FINAL_LABELS.has(labels[labels.length - 1]))
    return true;
  if (labels.length === 1)
    // Audit38 L2: bare metadata names too.
    return AUDIT37_DDNS_LABELS.has(labels[0])
      || AUDIT37_METADATA_PREFIXES.has(labels[0]);
  let idx = labels.length - 2;
  if (labels.length >= 3
      && labels[labels.length - 1].length === 2
      && AUDIT37_SECOND_LEVEL.has(
        labels[labels.length - 2]))
    idx = labels.length - 3;
  if (AUDIT37_DDNS_LABELS.has(labels[idx])
      || AUDIT37_METADATA_PREFIXES.has(labels[idx])
      || labels[idx].endsWith("-metadata"))
    // Audit38 L2: <cloud>-metadata by shape.
    return true;
  for (let i = 0; i + 2 < labels.length; i++)
    if (labels[i] === "metadata"
        && AUDIT37_METADATA_CLOUDS.has(labels[i + 1]))
      return true;
  return false;
}


// Audit28 platform L2: wildcard-DNS names embedding a
// private IP (127.0.0.1.sslip.io, 127-0-0-1.nip.io) and
// loopback/router resolver hosts refuse at config time,
// like webhooks; a public embedded IP stays legal.
function embeddedPrivateHost(host) {
  const dns = host.toLowerCase().replace(/\.$/, "");
  // Audit29 L2: DDNS/tunnel suffixes + metadata.goog.
  for (const name of ["traefik.me", "local.gd",
                      "routerlogin.net", "tplinkwifi.net",
                      "metadata.goog", "duckdns.org", "no-ip.org", "no-ip.com", "no-ip.biz", "no-ip.info", "dynu.net", "afraid.org", "mooo.com", "chickenkiller.com", "strangled.net", "ignorelist.com", "ngrok-free.app", "ngrok.io", "ngrok.app", "trycloudflare.com", "loca.lt", "localtunnel.me", "serveo.net", "pagekite.me", "bore.pub", "localhost.run", "zrok.io", "fuf.me", "ddns.net", "dyndns.org", "changeip.com",
                      // Audit30 L2: next DDNS/tunnel +
                      // metadata.* hostnames.
                      "ddnsfree.com", "dynu.com", "dyn.com", "dyndns.com", "noip.com", "dnsdynamic.org",
                      "zoneedit.com", "dnsmadeeasy.com", "cloudns.net", "he.net", "dynv6.net", "ipv64.net",
                      "desec.io", "cfargotunnel.com", "tunnel.pyjam.as", "pyjam.as", "expose.dev", "sharedwithexpose.com",
                      "instatunnel.my", "tunnelmole.net", "tunnelmole.com", "pinggy.link", "pinggy.io", "ssh-j.com",
                      "localhost.direct", "localtest.me", "lvh.me", "vcap.me", "metadata.server", "metadata.host",
                      "metadata.ad", "metadata.dc", "metadata.site", "metadata.google.com", "metadata.azure.internal", "metadata.local",
                      "metadata.internal", "metadata.corp", "metadata.lan", "metadata.home", "metadata.private", "instance-data",
                      "instance-data.ec2.internal", "compute-metadata", "computemetadata", "metadata.google.internal", "metadata.exchange",
                      // Audit31 L2: next service suffixes, legacy DynDNS/DDNS/tunnel suffixes and metadata hostnames (gaming/brand final labels zoom/teams/webex/whereby/gather/spatial/vrchat/roblox/minecraft/steam/battle/blizzard/riot/valorant and SDK LAN .localdomain/home.arpa stay deliberate legal).
                      "cloudflareaccess.com", "ngrok-free.dev", "telebit.io", "telebit.cloud", "ts.net",
                      "netbird.io", "zerotier.com", "husarnet.com", "outray.dev", "no-ip.net",
                      "dyndns-home.com", "dyndns-office.com", "dyndns-remote.com", "dyndns-server.com",
                      "dyndns-web.com", "dyndns-wiki.com", "dyndns-blog.com", "dyndns-at-home.com",
                      "dyndns-at-work.com", "dyndns-pics.com", "dyndns-ip.com", "dyndns.info", "dyndns.tv",
                      "dyndns.ws", "dyndns.name", "dyndns.mobi", "dyndns.cc", "dyndns.pro", "dyndns.biz",
                      "dyndns.us", "homeip.net", "homelinux.com", "homelinux.net", "homelinux.org",
                      "dnsalias.com", "dnsalias.net", "dnsalias.org", "dnsdojo.com", "dontexist.com",
                      "dontexist.net", "doomdns.com", "getmyip.com", "gotdns.com", "hobby-site.com",
                      "homeftp.net", "homeunix.com", "is-a-geek.com", "is-a-chef.com", "is-an-engineer.com",
                      "is-a-linux-user.org", "kicks-ass.net", "mine.nu", "selfip.com", "selfip.net",
                      "servebbs.com", "serveftp.net", "servegame.org", "servehttp.com", "serveirc.com",
                      "servemp3.com", "servep2p.com", "servepics.com", "servequake.com", "serveusers.com",
                      "simple-url.com", "thruhere.net", "freeddns.org", "ddns.me", "dynu.org",
                      "changeip.net", "changeip.org", "dnsdynamic.net", "zoneedit.net", "cloudns.org",
                      "metadata.azure.com", "imds.azure.com", "instance-metadata",
                      "instance-metadata.internal", "cloud-metadata", "cloud-metadata.internal",
                      "openstack-metadata", "metadata-service", "metadata-service.internal",
                      "instance-data-compute", "metadata-compute", "compute-metadata.internal",
                      "metadata.ec2.internal", "metadata.aws.internal", "metadata.gcp.internal",
                      "metadata.openstack.internal", "metadata.alibaba.internal", "metadata.oracle.internal",
                      "metadata.oci.internal", "metadata.compute.internal", "imds.local", "imds.internal",
                      "imds.corp", "imds.lan", "metadata2.google.internal",
                      // Audit32 L2: next service/device suffixes, router/NAS/No-IP-legacy DDNS + tunnel suffixes, metadata.google/metadata.<cloud>.com + metadata.openstack.org (CMS/brand final labels appwrite/pocketbase/directus/strapi/keystone/sanity/contentful/wordpress/drupal/joomla/magento/shopify/woocommerce/prestashop/opencart and SDK LAN .localdomain/home.arpa/.example/private IPs stay deliberate legal).
                      "ddnss.de", "hopto.org", "zapto.org", "sytes.net", "myftp.org", "myvnc.com",
                      "dlinkddns.com", "tplinkdns.com", "asuscomm.com", "mynetgear.com",
                      "synology.me", "quickconnect.to", "myqnapcloud.com", "qnapcloud.com",
                      "wd2go.com", "mycloud.com", "ngrok.dev", "netbird.cloud", "zerotier.one",
                      "twingate.com", "tailscale.com", "tailscale.net", "headscale.net",
                      "metadata.google", "metadata.aliyun.com", "metadata.alibabacloud.com",
                      "metadata.tencent.com", "metadata.baidu.com", "metadata.huawei.com",
                      "metadata.digitalocean.com", "metadata.linode.com", "metadata.vultr.com",
                      "metadata.hetzner.com", "metadata.ovh.com", "metadata.scaleway.com",
                      "metadata.upcloud.com", "metadata.oraclecloud.com", "metadata.ibm.com",
                      "metadata.sap.com", "metadata.vmware.com", "metadata.nutanix.com",
                      "metadata.openstack.org", "ec2-metadata", "ecs-metadata", "task-metadata",
                      "container-metadata", "metadata.ecs.internal", "metadata.aks.internal",
                      "metadata.gke.internal", "metadata.eks.internal", "imds.azure.internal",
                      // Audit33 L2: next service/device suffixes, FreeDNS/No-IP-legacy/Dynu DDNS + tunnel suffixes (plex.direct incl. embedded-IP forms), metadata.<cloud>.com + metadata.aws/ec2/oci (CMS/brand final labels ghost/hugo/jekyll/gatsby/nextjs/nuxt/svelte/astro/eleventy/hexo/pelican/mkdocs/docusaurus/gitbook/mediawiki/dokuwiki/bookstack/outline/wikijs/xwiki/redmine/mantis/bugzilla/xiaomi/daikin/mitsubishi/panasonic/toshiba/sharp/hitachi/fujitsu/gree/midea/bosch/siemens/miele/electrolux/frigidaire/kenmore/haier/hisense, zoom/webex/whereby and SDK LAN .example lookalikes/private metadata IPs stay deliberate legal; example.com stays legal).
                      "crabdance.com", "twilightparadox.com", "theworkpc.com", "serveftp.com",
                      "servegame.com", "serveminecraft.net", "serveblog.net", "servecool.com",
                      "servebeer.com", "dynns.com", "dynns.org", "dynns.net", "tunnelto.dev",
                      "dataplicity.com", "remote.it", "balena-cloud.com", "openziti.io",
                      "netfoundry.io", "plex.direct", "ddns.org", "ddns.info", "ddns.biz",
                      "ddns.us", "ddns.eu", "ddns.de", "metadata.oci.oraclecloud.com",
                      "metadata.oracle.com", "metadata.ibmcloud.com", "metadata.bluemix.net",
                      "metadata.softlayer.com", "metadata.rackspace.com",
                      "metadata.rackspacecloud.com", "metadata.akamai.com",
                      "metadata.ovhcloud.com", "metadata.exoscale.com", "metadata.exoscale.ch",
                      "metadata.cloudscale.ch", "metadata.infomaniak.com",
                      "metadata.hostinger.com", "metadata.namecheap.com", "metadata.godaddy.com",
                      "metadata.aws", "metadata.ec2", "metadata.oci",
                      // Audit34 L2: next service/device suffixes, DDNS/tunnel names, metadata.<cloud>.com + metadata.<svc>.{cloud,server,host,ad,dc,site}, localho.st embedded-IP (CMS/productivity + appliance final labels wordpress..smartsheet/whirlpool..youview, deliberate-legal public hosting run.app/vercel.app-class and SDK LAN names stay legal; example.com stays legal).
                      "instance-data.cloud", "instance-data.server", "instance-data.host",
                      "instance-data.ad", "instance-data.dc", "instance-data.site", "imds.cloud",
                      "imds.server", "imds.host", "imds.ad", "imds.dc", "imds.site",
                      "compute-metadata.cloud", "compute-metadata.server", "compute-metadata.host",
                      "compute-metadata.ad", "compute-metadata.dc", "compute-metadata.site",
                      "instance-metadata.cloud", "instance-metadata.server",
                      "instance-metadata.host", "instance-metadata.ad", "instance-metadata.dc",
                      "instance-metadata.site", "cloud-metadata.cloud", "cloud-metadata.server",
                      "cloud-metadata.host", "cloud-metadata.ad", "cloud-metadata.dc",
                      "cloud-metadata.site", "metadata-service.cloud", "metadata-service.server",
                      "metadata-service.host", "metadata-service.ad", "metadata-service.dc",
                      "metadata-service.site",
                      "dyndns-free.com", "dyndns-mail.com", "noip.me", "dedyn.io",
                      "dynamic-dns.net", "ddns.mobi", "ddns.name", "ddns.cc", "ddns.tv", "ddns.ws",
                      "dynu.biz", "dynu.info", "dynu.us", "dynu.eu", "dynu.de", "dynu.ca",
                      "dynu.me", "dynu.tv", "dynu.ws", "dynu.mobi", "dynu.name", "dynu.cc",
                      "devtunnels.ms", "tunnels.dev", "openvpn.net", "openvpn.cloud",
                      "twingate.io", "zscaler.net", "zscaler.com", "netskope.com",
                      "cloudflare-gateway.com", "warp.plus", "lndo.site", "ddev.site",
                      "localho.st", "metadata.contabo.com", "metadata.ionos.com",
                      "metadata.civo.com", "metadata.kamatera.com", "metadata.hostwinds.com",
                      "metadata.greencloud.com", "metadata.racknerd.com", "metadata.buyvm.com",
                      "metadata.virmach.com", "metadata.netcup.com", "metadata.hosthatch.com",
                      "metadata.servarica.com", "metadata.crunchbits.com",
                      "metadata.terrahost.com", "metadata.clouvider.com", "metadata.alexhost.com",
                      "metadata.flokinet.com", "metadata.orangewebsite.com", "metadata.gcp.cloud",
                      "metadata.gcp.server", "metadata.gcp.host", "metadata.gcp.ad",
                      "metadata.gcp.dc", "metadata.gcp.site", "metadata.google.cloud",
                      "metadata.google.server", "metadata.google.host", "metadata.google.ad",
                      "metadata.google.dc", "metadata.google.site", "metadata.aws.cloud",
                      "metadata.aws.server", "metadata.aws.host", "metadata.aws.ad",
                      "metadata.aws.dc", "metadata.aws.site", "metadata.ec2.cloud",
                      "metadata.ec2.server", "metadata.ec2.host", "metadata.ec2.ad",
                      "metadata.ec2.dc", "metadata.ec2.site", "metadata.azure.cloud",
                      "metadata.azure.server", "metadata.azure.host", "metadata.azure.ad",
                      "metadata.azure.dc", "metadata.azure.site", "metadata.oci.cloud",
                      "metadata.oci.server", "metadata.oci.host", "metadata.oci.ad",
                      "metadata.oci.dc", "metadata.oci.site", "metadata.oracle.cloud",
                      "metadata.oracle.server", "metadata.oracle.host", "metadata.oracle.ad",
                      "metadata.oracle.dc", "metadata.oracle.site", "metadata.ibm.cloud",
                      "metadata.ibm.server", "metadata.ibm.host", "metadata.ibm.ad",
                      "metadata.ibm.dc", "metadata.ibm.site", "metadata.alibaba.cloud",
                      "metadata.alibaba.server", "metadata.alibaba.host", "metadata.alibaba.ad",
                      "metadata.alibaba.dc", "metadata.alibaba.site", "metadata.aliyun.cloud",
                      "metadata.aliyun.server", "metadata.aliyun.host", "metadata.aliyun.ad",
                      "metadata.aliyun.dc", "metadata.aliyun.site", "metadata.tencent.cloud",
                      "metadata.tencent.server", "metadata.tencent.host", "metadata.tencent.ad",
                      "metadata.tencent.dc", "metadata.tencent.site", "metadata.baidu.cloud",
                      "metadata.baidu.server", "metadata.baidu.host", "metadata.baidu.ad",
                      "metadata.baidu.dc", "metadata.baidu.site", "metadata.volcengine.cloud",
                      "metadata.volcengine.server", "metadata.volcengine.host",
                      "metadata.volcengine.ad", "metadata.volcengine.dc",
                      "metadata.volcengine.site", "metadata.huawei.cloud",
                      "metadata.huawei.server", "metadata.huawei.host", "metadata.huawei.ad",
                      "metadata.huawei.dc", "metadata.huawei.site", "metadata.openstack.cloud",
                      "metadata.openstack.server", "metadata.openstack.host",
                      "metadata.openstack.ad", "metadata.openstack.dc", "metadata.openstack.site",
                      "metadata.kubernetes.cloud", "metadata.kubernetes.server",
                      "metadata.kubernetes.host", "metadata.kubernetes.ad",
                      "metadata.kubernetes.dc", "metadata.kubernetes.site", "metadata.k8s.cloud",
                      "metadata.k8s.server", "metadata.k8s.host", "metadata.k8s.ad",
                      "metadata.k8s.dc", "metadata.k8s.site", "metadata.docker.cloud",
                      "metadata.docker.server", "metadata.docker.host", "metadata.docker.ad",
                      "metadata.docker.dc", "metadata.docker.site", "metadata.consul.cloud",
                      "metadata.consul.server", "metadata.consul.host", "metadata.consul.ad",
                      "metadata.consul.dc", "metadata.consul.site", "metadata.vault.cloud",
                      "metadata.vault.server", "metadata.vault.host", "metadata.vault.ad",
                      "metadata.vault.dc", "metadata.vault.site", "metadata.nomad.cloud",
                      "metadata.nomad.server", "metadata.nomad.host", "metadata.nomad.ad",
                      "metadata.nomad.dc", "metadata.nomad.site", "metadata.etcd.cloud",
                      "metadata.etcd.server", "metadata.etcd.host", "metadata.etcd.ad",
                      "metadata.etcd.dc", "metadata.etcd.site", "metadata.zookeeper.cloud",
                      "metadata.zookeeper.server", "metadata.zookeeper.host",
                      "metadata.zookeeper.ad", "metadata.zookeeper.dc", "metadata.zookeeper.site",
                      "metadata.kafka.cloud", "metadata.kafka.server", "metadata.kafka.host",
                      "metadata.kafka.ad", "metadata.kafka.dc", "metadata.kafka.site",
                      "metadata.redis.cloud", "metadata.redis.server", "metadata.redis.host",
                      "metadata.redis.ad", "metadata.redis.dc", "metadata.redis.site",
                      "metadata.mysql.cloud", "metadata.mysql.server", "metadata.mysql.host",
                      "metadata.mysql.ad", "metadata.mysql.dc", "metadata.mysql.site",
                      "metadata.postgres.cloud", "metadata.postgres.server",
                      "metadata.postgres.host", "metadata.postgres.ad", "metadata.postgres.dc",
                      "metadata.postgres.site", "metadata.mongodb.cloud",
                      "metadata.mongodb.server", "metadata.mongodb.host", "metadata.mongodb.ad",
                      "metadata.mongodb.dc", "metadata.mongodb.site",
                      "metadata.elasticsearch.cloud", "metadata.elasticsearch.server",
                      "metadata.elasticsearch.host", "metadata.elasticsearch.ad",
                      // Audit35 L2 resolver/DDNS/metadata.
                      "metadata.alibaba.com", "metadata.volcengine.com", "metadata.openstack.com", "metadata.kubernetes.com",
                      "metadata.docker.com", "metadata.consul.com", "metadata.vault.com", "metadata.nomad.com",
                      "metadata.etcd.com", "metadata.zookeeper.com", "metadata.kafka.com", "metadata.redis.com",
                      "metadata.mysql.com", "metadata.postgres.com", "metadata.mongodb.com", "metadata.elasticsearch.com",
                      "metadata.gcp.com", "metadata.aws.com", "metadata.ec2.com", "metadata.oci.com",
                      "metadata.k8s.com",
                      "freemyip.com", "dynv6.com", "ipv64.de", "tunnelbroker.net",
                      "sixxs.net", "gogo6.com", "freenet6.net", "teredo.net",
                      "miredo.net", "isatap.net", "inlets.dev", "tailscale.io",
                      "netbird.com", "headscale.io", "wireguard.com", "openvpn.com",
                      "pritunl.com", "outline.com", "shadowsocks.com", "v2ray.com",
                      "xray.com", "trojan.com", "hysteria.com", "tuic.com",
                      "clash.com", "zerotier-one.com", "duckdns.com", "noip.org",
                      "noip.net", "noip.biz", "noip.info", "noip.us",
                      "noip.eu", "noip.de", "noip.ca", "dyndns.net",
                      "dyndns.eu", "dyndns.de", "dyndns.ca", "dyndns.me",
                      "ddns.com", "ddns.ca", "dynu.io", "dynu.co",
                      "changeip.info", "changeip.biz", "freeddns.com", "freeddns.net",
                      "freeddns.info", "dedyn.com", "dedyn.net", "dedyn.org",
                      "dynamic-dns.com", "dynamic-dns.org", "dynamic-dns.info", "ngrok.com",
                      "ngrok.net", "devtunnels.com", "devtunnels.io", "devtunnels.net",
                      "tunnels.com", "tunnels.io", "tunnels.net", "localtunnel.com",
                      "localtunnel.io", "serveo.com", "serveo.io", "pagekite.com",
                      "pagekite.io", "expose.com", "expose.io", "bore.com",
                      "bore.io", "inlets.com", "inlets.io", "frp.com",
                      "nps.com", "metadata.digitalocean.cloud", "metadata.digitalocean.server", "metadata.linode.cloud",
                      "metadata.linode.server", "metadata.akamai.cloud", "metadata.akamai.server", "metadata.vultr.cloud",
                      "metadata.vultr.server", "metadata.hetzner.cloud", "metadata.hetzner.server", "metadata.ovh.cloud",
                      "metadata.ovh.server", "metadata.scaleway.cloud", "metadata.scaleway.server", "metadata.upcloud.cloud",
                      "metadata.upcloud.server", "metadata.contabo.cloud", "metadata.contabo.server", "metadata.ionos.cloud",
                      "metadata.ionos.server", "metadata.civo.cloud", "metadata.civo.server", "metadata.kamatera.cloud",
                      "metadata.kamatera.server", "metadata.hostwinds.cloud", "metadata.hostwinds.server", "metadata.greencloud.cloud",
                      "metadata.greencloud.server", "metadata.racknerd.cloud", "metadata.racknerd.server", "metadata.buyvm.cloud",
                      "metadata.buyvm.server", "metadata.virmach.cloud", "metadata.virmach.server", "metadata.netcup.cloud",
                      "metadata.netcup.server", "metadata.hosthatch.cloud", "metadata.hosthatch.server", "metadata.servarica.cloud",
                      "metadata.servarica.server", "metadata.crunchbits.cloud", "metadata.crunchbits.server", "metadata.terrahost.cloud",
                      "metadata.terrahost.server", "metadata.clouvider.cloud", "metadata.clouvider.server", "metadata.alexhost.cloud",
                      "metadata.alexhost.server", "metadata.flokinet.cloud", "metadata.flokinet.server", "metadata.orangewebsite.cloud",
                      "metadata.orangewebsite.server", "metadata.gcp.intranet", "metadata.gcp.network", "metadata.gcp.domain",
                      "metadata.gcp.zone", "metadata.gcp.region", "metadata.gcp.az", "metadata.gcp.vpc",
                      "metadata.gcp.vnet", "metadata.gcp.subnet", "metadata.gcp.cluster", "metadata.gcp.node",
                      "metadata.gcp.instance", "metadata.gcp.vm", "metadata.gcp.hypervisor", "metadata.google.intranet",
                      "metadata.google.network", "metadata.google.domain", "metadata.google.zone", "metadata.google.region",
                      "metadata.google.az", "metadata.google.vpc", "metadata.google.vnet", "metadata.google.subnet",
                      "metadata.google.cluster", "metadata.google.node", "metadata.google.instance", "metadata.google.vm",
                      "metadata.google.hypervisor", "metadata.aws.intranet", "metadata.aws.network", "metadata.aws.domain",
                      "metadata.aws.zone", "metadata.aws.region", "metadata.aws.az", "metadata.aws.vpc",
                      "metadata.aws.vnet", "metadata.aws.subnet", "metadata.aws.cluster", "metadata.aws.node",
                      "metadata.aws.instance", "metadata.aws.vm", "metadata.aws.hypervisor", "metadata.ec2.intranet",
                      "metadata.ec2.network", "metadata.ec2.domain", "metadata.ec2.zone", "metadata.ec2.region",
                      "metadata.ec2.az", "metadata.ec2.vpc", "metadata.ec2.vnet", "metadata.ec2.subnet",
                      "metadata.ec2.cluster", "metadata.ec2.node", "metadata.ec2.instance", "metadata.ec2.vm",
                      "metadata.ec2.hypervisor", "metadata.azure.intranet", "metadata.azure.network", "metadata.azure.domain",
                      "metadata.azure.zone", "metadata.azure.region", "metadata.azure.az", "metadata.azure.vpc",
                      "metadata.azure.vnet", "metadata.azure.subnet", "metadata.azure.cluster", "metadata.azure.node",
                      "metadata.azure.instance", "metadata.azure.vm", "metadata.azure.hypervisor", "metadata.oci.intranet",
                      "metadata.oci.network", "metadata.oci.domain", "metadata.oci.zone", "metadata.oci.region",
                      "metadata.oci.az", "metadata.oci.vpc", "metadata.oci.vnet", "metadata.oci.subnet",
                      "metadata.oci.cluster", "metadata.oci.node", "metadata.oci.instance", "metadata.oci.vm",
                      "metadata.oci.hypervisor", "metadata.oracle.intranet", "metadata.oracle.network", "metadata.oracle.domain",
                      "metadata.oracle.zone", "metadata.oracle.region", "metadata.oracle.az", "metadata.oracle.vpc",
                      "metadata.oracle.vnet", "metadata.oracle.subnet", "metadata.oracle.cluster", "metadata.oracle.node",
                      "metadata.oracle.instance", "metadata.oracle.vm", "metadata.oracle.hypervisor", "metadata.ibm.intranet",
                      "metadata.ibm.network", "metadata.ibm.domain", "metadata.ibm.zone", "metadata.ibm.region",
                      "metadata.ibm.az", "metadata.ibm.vpc", "metadata.ibm.vnet", "metadata.ibm.subnet",
                      "metadata.ibm.cluster", "metadata.ibm.node", "metadata.ibm.instance", "metadata.ibm.vm",
                      "metadata.ibm.hypervisor", "metadata.alibaba.intranet", "metadata.alibaba.network", "metadata.alibaba.domain",
                      "metadata.alibaba.zone", "metadata.alibaba.region", "metadata.alibaba.az", "metadata.alibaba.vpc",
                      "metadata.alibaba.vnet", "metadata.alibaba.subnet", "metadata.alibaba.cluster", "metadata.alibaba.node",
                      "metadata.alibaba.instance", "metadata.alibaba.vm", "metadata.alibaba.hypervisor", "metadata.aliyun.intranet",
                      "metadata.aliyun.network", "metadata.aliyun.domain", "metadata.aliyun.zone", "metadata.aliyun.region",
                      "metadata.aliyun.az", "metadata.aliyun.vpc", "metadata.aliyun.vnet", "metadata.aliyun.subnet",
                      "metadata.aliyun.cluster", "metadata.aliyun.node", "metadata.aliyun.instance", "metadata.aliyun.vm",
                      "metadata.aliyun.hypervisor", "metadata.tencent.intranet", "metadata.tencent.network", "metadata.tencent.domain",
                      "metadata.tencent.zone", "metadata.tencent.region", "metadata.tencent.az", "metadata.tencent.vpc",
                      "metadata.tencent.vnet", "metadata.tencent.subnet", "metadata.tencent.cluster", "metadata.tencent.node",
                      "metadata.tencent.instance", "metadata.tencent.vm", "metadata.tencent.hypervisor", "metadata.baidu.intranet",
                      "metadata.baidu.network", "metadata.baidu.domain", "metadata.baidu.zone", "metadata.baidu.region",
                      "metadata.baidu.az", "metadata.baidu.vpc", "metadata.baidu.vnet", "metadata.baidu.subnet",
                      "metadata.baidu.cluster", "metadata.baidu.node", "metadata.baidu.instance", "metadata.baidu.vm",
                      "metadata.baidu.hypervisor", "metadata.volcengine.intranet", "metadata.volcengine.network", "metadata.volcengine.domain",
                      "metadata.volcengine.zone", "metadata.volcengine.region", "metadata.volcengine.az", "metadata.volcengine.vpc",
                      "metadata.volcengine.vnet", "metadata.volcengine.subnet", "metadata.volcengine.cluster", "metadata.volcengine.node",
                      "metadata.volcengine.instance", "metadata.volcengine.vm", "metadata.volcengine.hypervisor", "metadata.huawei.intranet",
                      "metadata.huawei.network", "metadata.huawei.domain", "metadata.huawei.zone", "metadata.huawei.region",
                      "metadata.huawei.az", "metadata.huawei.vpc", "metadata.huawei.vnet", "metadata.huawei.subnet",
                      "metadata.huawei.cluster", "metadata.huawei.node", "metadata.huawei.instance", "metadata.huawei.vm",
                      "metadata.huawei.hypervisor", "metadata.openstack.intranet", "metadata.openstack.network", "metadata.openstack.domain",
                      "metadata.openstack.zone", "metadata.openstack.region", "metadata.openstack.az", "metadata.openstack.vpc",
                      "metadata.openstack.vnet", "metadata.openstack.subnet", "metadata.openstack.cluster", "metadata.openstack.node",
                      "metadata.openstack.instance", "metadata.openstack.vm", "metadata.openstack.hypervisor", "metadata.kubernetes.intranet",
                      "metadata.kubernetes.network", "metadata.kubernetes.domain", "metadata.kubernetes.zone", "metadata.kubernetes.region",
                      "metadata.kubernetes.az", "metadata.kubernetes.vpc", "metadata.kubernetes.vnet", "metadata.kubernetes.subnet",
                      "metadata.kubernetes.cluster", "metadata.kubernetes.node", "metadata.kubernetes.instance", "metadata.kubernetes.vm",
                      "metadata.kubernetes.hypervisor", "metadata.k8s.intranet", "metadata.k8s.network", "metadata.k8s.domain",
                      "metadata.k8s.zone", "metadata.k8s.region", "metadata.k8s.az", "metadata.k8s.vpc",
                      "metadata.k8s.vnet", "metadata.k8s.subnet", "metadata.k8s.cluster", "metadata.k8s.node",
                      "metadata.k8s.instance", "metadata.k8s.vm", "metadata.k8s.hypervisor", "metadata.docker.intranet",
                      "metadata.docker.network", "metadata.docker.domain", "metadata.docker.zone", "metadata.docker.region",
                      "metadata.docker.az", "metadata.docker.vpc", "metadata.docker.vnet", "metadata.docker.subnet",
                      "metadata.docker.cluster", "metadata.docker.node", "metadata.docker.instance", "metadata.docker.vm",
                      "metadata.docker.hypervisor", "metadata.consul.intranet", "metadata.consul.network", "metadata.consul.domain",
                      "metadata.consul.zone", "metadata.consul.region", "metadata.consul.az", "metadata.consul.vpc",
                      "metadata.consul.vnet", "metadata.consul.subnet", "metadata.consul.cluster", "metadata.consul.node",
                      "metadata.consul.instance", "metadata.consul.vm", "metadata.consul.hypervisor", "metadata.vault.intranet",
                      "metadata.vault.network", "metadata.vault.domain", "metadata.vault.zone", "metadata.vault.region",
                      "metadata.vault.az", "metadata.vault.vpc", "metadata.vault.vnet", "metadata.vault.subnet",
                      "metadata.vault.cluster", "metadata.vault.node", "metadata.vault.instance", "metadata.vault.vm",
                      "metadata.vault.hypervisor", "metadata.nomad.intranet", "metadata.nomad.network", "metadata.nomad.domain",
                      "metadata.nomad.zone", "metadata.nomad.region", "metadata.nomad.az", "metadata.nomad.vpc",
                      "metadata.nomad.vnet", "metadata.nomad.subnet", "metadata.nomad.cluster", "metadata.nomad.node",
                      "metadata.nomad.instance", "metadata.nomad.vm", "metadata.nomad.hypervisor", "metadata.etcd.intranet",
                      "metadata.etcd.network", "metadata.etcd.domain", "metadata.etcd.zone", "metadata.etcd.region",
                      "metadata.etcd.az", "metadata.etcd.vpc", "metadata.etcd.vnet", "metadata.etcd.subnet",
                      "metadata.etcd.cluster", "metadata.etcd.node", "metadata.etcd.instance", "metadata.etcd.vm",
                      "metadata.etcd.hypervisor", "metadata.zookeeper.intranet", "metadata.zookeeper.network", "metadata.zookeeper.domain",
                      "metadata.zookeeper.zone", "metadata.zookeeper.region", "metadata.zookeeper.az", "metadata.zookeeper.vpc",
                      "metadata.zookeeper.vnet", "metadata.zookeeper.subnet", "metadata.zookeeper.cluster", "metadata.zookeeper.node",
                      "metadata.zookeeper.instance", "metadata.zookeeper.vm", "metadata.zookeeper.hypervisor", "metadata.kafka.intranet",
                      "metadata.kafka.network", "metadata.kafka.domain", "metadata.kafka.zone", "metadata.kafka.region",
                      "metadata.kafka.az", "metadata.kafka.vpc", "metadata.kafka.vnet", "metadata.kafka.subnet",
                      "metadata.kafka.cluster", "metadata.kafka.node", "metadata.kafka.instance", "metadata.kafka.vm",
                      "metadata.kafka.hypervisor", "metadata.redis.intranet", "metadata.redis.network", "metadata.redis.domain",
                      "metadata.redis.zone", "metadata.redis.region", "metadata.redis.az", "metadata.redis.vpc",
                      "metadata.redis.vnet", "metadata.redis.subnet", "metadata.redis.cluster", "metadata.redis.node",
                      "metadata.redis.instance", "metadata.redis.vm", "metadata.redis.hypervisor", "metadata.mysql.intranet",
                      "metadata.mysql.network", "metadata.mysql.domain", "metadata.mysql.zone", "metadata.mysql.region",
                      "metadata.mysql.az", "metadata.mysql.vpc", "metadata.mysql.vnet", "metadata.mysql.subnet",
                      "metadata.mysql.cluster", "metadata.mysql.node", "metadata.mysql.instance", "metadata.mysql.vm",
                      "metadata.mysql.hypervisor", "metadata.postgres.intranet", "metadata.postgres.network", "metadata.postgres.domain",
                      "metadata.postgres.zone", "metadata.postgres.region", "metadata.postgres.az", "metadata.postgres.vpc",
                      "metadata.postgres.vnet", "metadata.postgres.subnet", "metadata.postgres.cluster", "metadata.postgres.node",
                      "metadata.postgres.instance", "metadata.postgres.vm", "metadata.postgres.hypervisor", "metadata.mongodb.intranet",
                      "metadata.mongodb.network", "metadata.mongodb.domain", "metadata.mongodb.zone", "metadata.mongodb.region",
                      "metadata.mongodb.az", "metadata.mongodb.vpc", "metadata.mongodb.vnet", "metadata.mongodb.subnet",
                      "metadata.mongodb.cluster", "metadata.mongodb.node", "metadata.mongodb.instance", "metadata.mongodb.vm",
                      "metadata.mongodb.hypervisor", "metadata.elasticsearch.intranet", "metadata.elasticsearch.network", "metadata.elasticsearch.domain",
                      "metadata.elasticsearch.zone", "metadata.elasticsearch.region", "metadata.elasticsearch.az", "metadata.elasticsearch.vpc",
                      "metadata.elasticsearch.vnet", "metadata.elasticsearch.subnet", "metadata.elasticsearch.cluster", "metadata.elasticsearch.node",
                      "metadata.elasticsearch.instance", "metadata.elasticsearch.vm", "metadata.elasticsearch.hypervisor", "instance-data.intranet",
                      "instance-data.network", "instance-data.domain", "instance-data.zone", "instance-data.region",
                      "instance-data.az", "instance-data.vpc", "instance-data.vnet", "instance-data.subnet",
                      "instance-data.cluster", "instance-data.node", "instance-data.instance", "instance-data.vm",
                      "instance-data.hypervisor", "imds.intranet", "imds.network", "imds.domain",
                      "imds.zone", "imds.region", "imds.az", "imds.vpc",
                      "imds.vnet", "imds.subnet", "imds.cluster", "imds.node",
                      "imds.instance", "imds.vm", "imds.hypervisor", "compute-metadata.intranet",
                      "compute-metadata.network", "compute-metadata.domain", "compute-metadata.zone", "compute-metadata.region",
                      "compute-metadata.az", "compute-metadata.vpc", "compute-metadata.vnet", "compute-metadata.subnet",
                      "compute-metadata.cluster", "compute-metadata.node", "compute-metadata.instance", "compute-metadata.vm",
                      "compute-metadata.hypervisor", "instance-metadata.intranet", "instance-metadata.network", "instance-metadata.domain",
                      "instance-metadata.zone", "instance-metadata.region", "instance-metadata.az", "instance-metadata.vpc",
                      "instance-metadata.vnet", "instance-metadata.subnet", "instance-metadata.cluster", "instance-metadata.node",
                      "instance-metadata.instance", "instance-metadata.vm", "instance-metadata.hypervisor", "cloud-metadata.intranet",
                      "cloud-metadata.network", "cloud-metadata.domain", "cloud-metadata.zone", "cloud-metadata.region",
                      "cloud-metadata.az", "cloud-metadata.vpc", "cloud-metadata.vnet", "cloud-metadata.subnet",
                      "cloud-metadata.cluster", "cloud-metadata.node", "cloud-metadata.instance", "cloud-metadata.vm",
                      "cloud-metadata.hypervisor", "metadata-service.intranet", "metadata-service.network", "metadata-service.domain",
                      "metadata-service.zone", "metadata-service.region", "metadata-service.az", "metadata-service.vpc",
                      "metadata-service.vnet", "metadata-service.subnet", "metadata-service.cluster", "metadata-service.node",
                      "metadata-service.instance", "metadata-service.vm", "metadata-service.hypervisor",
                      "metadata.elasticsearch.dc", "metadata.elasticsearch.site",
                      // Audit36 L2 resolver/DDNS/metadata + fritz.box.
                      "no-ip.us", "no-ip.eu", "no-ip.de", "no-ip.ca", "no-ip.me", "no-ip.tv",
                      "feste-ip.net", "spdns.de", "goip.de", "selfhost.de", "twodns.de",
                      "ddns-home.de", "myfritz.net", "banyan.com", "perimeter81.com",
                      "catonetworks.com", "aryaka.com", "cradlepoint.com", "peplink.com",
                      "teltonika.com", "digi.com", "lantronix.com", "moxa.com",
                      "advantech.com", "siemens.com", "rockwell.com", "schneider.com",
                      "abb.com", "duckdns.net", "localtunnel.net", "pagekite.net",
                      "inlets.net", "frp.io", "nps.io", "devtunnels.dev", "lhr.life",
                      "netmaker.io", "nebula.io", "defined.net", "firezone.dev",
                      "wireguard.io", "openvpn.io", "pritunl.io", "outline.io",
                      "shadowsocks.io", "v2ray.io", "fritz.box", "metadata.hostinger.com",
                      "metadata.hostinger.cloud", "metadata.hostinger.server",
                      "metadata.bluehost.com", "metadata.bluehost.cloud",
                      "metadata.bluehost.server", "metadata.godaddy.com",
                      "metadata.godaddy.cloud", "metadata.godaddy.server",
                      "metadata.namecheap.com", "metadata.namecheap.cloud",
                      "metadata.namecheap.server", "metadata.dreamhost.com",
                      "metadata.dreamhost.cloud", "metadata.dreamhost.server",
                      "metadata.siteground.com", "metadata.siteground.cloud",
                      "metadata.siteground.server", "metadata.a2hosting.com",
                      "metadata.a2hosting.cloud", "metadata.a2hosting.server",
                      "metadata.inmotion.com", "metadata.inmotion.cloud",
                      "metadata.inmotion.server", "metadata.greengeeks.com",
                      "metadata.greengeeks.cloud", "metadata.greengeeks.server",
                      "metadata.hostgator.com", "metadata.hostgator.cloud",
                      "metadata.hostgator.server", "metadata.liquidweb.com",
                      "metadata.liquidweb.cloud", "metadata.liquidweb.server",
                      "metadata.wpengine.com", "metadata.wpengine.cloud",
                      "metadata.wpengine.server", "metadata.kinsta.com",
                      "metadata.kinsta.cloud", "metadata.kinsta.server",
                      "metadata.pantheon.com", "metadata.pantheon.cloud",
                      "metadata.pantheon.server", "metadata.platformsh.com",
                      "metadata.platformsh.cloud", "metadata.platformsh.server",
                      "metadata.acquia.com", "metadata.acquia.cloud", "metadata.acquia.server",
                      "metadata.heroku.com", "metadata.heroku.cloud", "metadata.heroku.server",
                      "metadata.render.com", "metadata.render.cloud", "metadata.render.server",
                      "metadata.railway.com", "metadata.railway.cloud",
                      "metadata.railway.server", "metadata.flyio.com", "metadata.flyio.cloud",
                      "metadata.flyio.server", "metadata.deno.com", "metadata.deno.cloud",
                      "metadata.deno.server", "metadata.netlify.com", "metadata.netlify.cloud",
                      "metadata.netlify.server", "metadata.vercel.com",
                      "metadata.vercel.cloud", "metadata.vercel.server", "metadata.surge.com",
                      "metadata.surge.cloud", "metadata.surge.server", "metadata.firebase.com",
                      "metadata.firebase.cloud", "metadata.firebase.server",
                      "metadata.supabase.com", "metadata.supabase.cloud",
                      "metadata.supabase.server", "metadata.planetscale.com",
                      "metadata.planetscale.cloud", "metadata.planetscale.server",
                      "metadata.neon.com", "metadata.neon.cloud", "metadata.neon.server",
                      "metadata.turso.com", "metadata.turso.cloud", "metadata.turso.server",
                      "metadata.upstash.com", "metadata.upstash.cloud",
                      "metadata.upstash.server", "metadata.cockroach.com",
                      "metadata.cockroach.cloud", "metadata.cockroach.server",
                      "metadata.yugabyte.com", "metadata.yugabyte.cloud",
                      "metadata.yugabyte.server", "metadata.tidb.com", "metadata.tidb.cloud",
                      "metadata.tidb.server", "metadata.singlestore.com",
                      "metadata.singlestore.cloud", "metadata.singlestore.server",
                      "metadata.snowflake.com", "metadata.snowflake.cloud",
                      "metadata.snowflake.server", "metadata.databricks.com",
                      "metadata.databricks.cloud", "metadata.databricks.server",
                      "metadata.confluent.com", "metadata.confluent.cloud",
                      "metadata.confluent.server", "metadata.aiven.com",
                      "metadata.aiven.cloud", "metadata.aiven.server",
                      "metadata.instaclustr.com", "metadata.instaclustr.cloud",
                      "metadata.instaclustr.server", "metadata.atlas.com",
                      "metadata.atlas.cloud", "metadata.atlas.server", "metadata.cosmos.com",
                      "metadata.cosmos.cloud", "metadata.cosmos.server",
                      "metadata.dynamodb.com", "metadata.dynamodb.cloud",
                      "metadata.dynamodb.server", "metadata.firestore.com",
                      "metadata.firestore.cloud", "metadata.firestore.server",
                      "metadata.spanner.com", "metadata.spanner.cloud",
                      "metadata.spanner.server", "metadata.bigtable.com",
                      "metadata.bigtable.cloud", "metadata.bigtable.server",
                      "metadata.aurora.com", "metadata.aurora.cloud", "metadata.aurora.server",
                      "metadata.rds.com", "metadata.rds.cloud", "metadata.rds.server",
                      "metadata.elasticache.com", "metadata.elasticache.cloud",
                      "metadata.elasticache.server", "metadata.memorystore.com",
                      "metadata.memorystore.cloud", "metadata.memorystore.server",
                      "metadata.valkey.com", "metadata.valkey.cloud", "metadata.valkey.server",
                      "metadata.dragonfly.com", "metadata.dragonfly.cloud",
                      "metadata.dragonfly.server", "metadata.keydb.com",
                      "metadata.keydb.cloud", "metadata.keydb.server", "metadata.garnet.com",
                      "metadata.garnet.cloud", "metadata.garnet.server",
                      "metadata.memcached.com", "metadata.memcached.cloud",
                      "metadata.memcached.server", "metadata.hazelcast.com",
                      "metadata.hazelcast.cloud", "metadata.hazelcast.server",
                      "metadata.ignite.com", "metadata.ignite.cloud", "metadata.ignite.server",
                      "metadata.gridgain.com", "metadata.gridgain.cloud",
                      "metadata.gridgain.server", "metadata.coherence.com",
                      "metadata.coherence.cloud", "metadata.coherence.server",
                      "metadata.infinispan.com", "metadata.infinispan.cloud",
                      "metadata.infinispan.server",
                      ]) {
    if (dns === name || dns.endsWith("." + name)) return true;
  }
  for (const suffix of [".sslip.io", ".nip.io", ".xip.io"]) {
    if (!dns.endsWith(suffix)) continue;
    // Audit30 L2: suffix-label spellings
    // (127.0.0.1.app.sslip.io, 127-0-0-1-app.sslip.io).
    const tokens = dns.slice(0, -suffix.length).split(/[.-]/);
    const numeric = /^(?:0x[0-9a-f]+|[0-9]+)$/;
    const runs = [];
    let current = [];
    for (const token of tokens) {
      if (numeric.test(token)) current.push(token);
      else if (current.length) { runs.push(current); current = []; }
    }
    if (current.length) runs.push(current);
    let run = [];
    for (let i = runs.length - 1; i >= 0; i--) {
      const candidate = runs[i];
      if ((i === runs.length - 1 && tokens.length
            && numeric.test(tokens[tokens.length - 1]))
          || candidate.length >= 2
          || candidate[0].startsWith("0x")
          || candidate[0].length >= 7) { run = candidate; break; }
    }
    // Audit32 L2: bare wildcard-DNS name with no numeric
    // token (x.sslip.io) refuses; lone short number legal.
    if (!run.length) return !runs.length;
    const values = run.slice(-4).map((part) =>
      part.startsWith("0x") ? parseInt(part, 16)
        : part.length > 1 && part.startsWith("0")
            && /^[0-7]+$/.test(part) ? parseInt(part, 8)
          : parseInt(part, 10));
    const limits = [[4294967295], [255, 16777215],
                    [255, 255, 65535],
                    [255, 255, 255, 255]][values.length - 1];
    if (values.some((v, i) => v > limits[i])) return true;
    let packed;
    if (values.length === 1) packed = values[0];
    else if (values.length === 2) {
      packed = values[0] * 16777216 + values[1];
    } else if (values.length === 3) {
      packed = values[0] * 16777216 + values[1] * 65536
        + values[2];
    } else {
      packed = values[0] * 16777216 + values[1] * 65536
        + values[2] * 256 + values[3];
    }
    const a = Math.floor(packed / 16777216);
    const b = Math.floor(packed / 65536) % 256;
    const c = Math.floor(packed / 256) % 256;
    return a === 0 || a === 10 || a === 127 || a >= 240
      || (a === 100 && b >= 64 && b <= 127)
      || (a === 169 && b === 254)
      || (a === 172 && b >= 16 && b <= 31)
      || (a === 192 && (b === 168
          || (b === 0 && (c === 0 || c === 2))
          || (b === 88 && c === 99)))
      || (a === 198 && (b === 18 || b === 19
          || (b === 51 && c === 100)))
      || (a === 203 && b === 0 && c === 113);
  }
  return false;
}

/**
 * Validate baseUrl (Audit4 M3). "" = same origin (browser) stays
 * supported; anything else must be an http(s) ORIGIN: host present,
 * no userinfo, no query, no fragment, path empty or "/" only.
 * Plain http is refused for non-loopback hosts (password, session,
 * CSRF and API key would travel cleartext). Error messages never
 * echo the raw value, so userinfo can never leak into logs.
 */
function parseBaseUrl(baseUrl) {
  if (baseUrl === "") return { baseUrl: "", scheme: null, host: null };
  const bad = (why) => new ValidationError(
    `baseUrl sahi nahi hai (${why}) / baseUrl must be "" (same origin) ` +
    `or an http(s) origin like "https://example.com" or ` +
    `"http://127.0.0.1:8765" — no userinfo, query, fragment or path`,
    { code: "invalid_base_url" });
  if (typeof baseUrl !== "string") throw bad("string chahiye");
  // Whitespace/control/backslash: URL parsers silently strip or
  // reinterpret these, which can smuggle a different host.
  if (/[\s\\\u0000-\u001f\u007f]/.test(baseUrl)) throw bad("whitespace/control");
  if (baseUrl.includes("?") || baseUrl.includes("#")) {
    throw bad("query/fragment nahi chalega");
  }
  // Audit15 platform L5: require the literal scheme:// form --
  // new URL() silently repairs "https:///example.com" and
  // "https:example.com" into a host the Python SDK refuses.
  if (!/^https?:\/\/[^/]/i.test(baseUrl)) throw bad("scheme:// chahiye");
  let url;
  try { url = new URL(baseUrl); } catch { throw bad("URL parse nahi hua"); }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw bad("sirf http/https chalega");
  }
  if (!url.hostname) throw bad("host khali hai");
  const authority = baseUrl.slice(baseUrl.indexOf("://") + 3).split("/")[0];
  if (url.username || url.password || authority.includes("@")) {
    throw bad("userinfo (user:password@) nahi chalega");
  }
  // Audit22 platform M3: judge deviation characters on the
  // RAW authority, like the Python SDK/webhooks. new URL()
  // UTS46-maps the Kelvin sign to plain "k" (a different
  // domain: credentials/API key went to k.example.com),
  // ligature/fullwidth labels onto plain ASCII, and punycodes
  // sharp-s/final-sigma/ZWJ/ZWNJ spellings the Python SDK
  // refuses. Fail closed typed: write the xn-- form (or the
  // plain ASCII domain, if that is really the one meant).
  // Legit IDN labels still punycode (münchen.de ->
  // xn--mnchen-3ya.de), and xn--/ASCII hosts work as before.
  // A percent-encoded host is refused for the same reason:
  // the typed spelling is not the domain that would be used.
  const rawHost = authority.startsWith("[")
    ? authority.slice(1, authority.indexOf("]"))
    : authority.split(":")[0];
  const deviation = "host ke is akshar ka punycode (xn--) roop " +
    "likho; ye spelling dusre domain par ja sakti hai";
  // Audit24 platform M3: nameprep/UTS46 ignored characters
  // (soft hyphen, CGJ, ZWSP, word joiner, U+206A-206F,
  // Mongolian vowel separators, Khmer inherent, variation
  // selectors incl. supplementary, bidi/isolate controls,
  // Arabic letter mark, BOM) are dropped by URL mapping
  // inside a label that still punycodes, collapsing e.g.
  // a<U+00AD>ü.example.com onto aü.example.com. Refuse
  // them typed on the raw authority, like the Python SDK;
  // legit IDN/ASCII/xn-- hosts are unaffected.
  // Audit25 platform M3: the next collapse set -- invisible
  // math operators U+2061-U+2064 and Hangul fillers
  // U+115F/U+1160/U+FFA0/U+3164 also normalise onto the
  // plain punycode host in WHATWG URL mapping (Python SDK
  // and webhooks refuse or distinct-encode them, so no
  // collapse there); refuse them typed here too.
  // Audit26 platform M2: shorthand format controls
  // U+1BCA0-U+1BCA3 and musical begin/end U+1D173-U+1D17A
  // collapse the same way (full sweep, exactly these 12;
  // Python SDK/webhooks refuse or distinct-encode them).
  // Surrogate-pair arms below refuse them typed.
  if (rawHost.includes("%")
      || /[ßẞς\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\u212a]/.test(rawHost)
      || /\udb40[\udd00-\uddef]/.test(rawHost)
      || /\ud82f[\udca0-\udca3]/.test(rawHost)
      || /\ud834[\udd73-\udd7a]/.test(rawHost)) {
    throw bad(deviation);
  }
  // Audit23 platform M3: WHATWG URL also treats the
  // ideographic/fullwidth dots (U+3002, U+FF0E, U+FF61)
  // as label separators, so splitting the raw host only
  // on ASCII "." made the label counts differ and the
  // collapse check below was skipped entirely
  // (fullwidth example + ideographic dot -> example.com).
  // Split on every separator URL splits on, refuse a
  // trailing unicode dot (the ASCII trailing dot stays
  // legal), and drop the length-equality guard: any
  // non-ASCII raw label whose mapped form is not xn--
  // refuses, whatever the label count. Legit IDN still
  // punycodes (m\u00fcnchen + ideographic dot included).
  if (/[\u3002\uff0e\uff61]$/.test(rawHost)) {
    throw bad(deviation);
  }
  // Audit27 platform M2: NFKC-variant letters inside an
  // IDN label (fullwidth/circled/math/ligature/modifier
  // spellings of a plain letter, micro sign, Ohm/Angstrom
  // signs, degree-C/F) collapse onto the plain domain
  // when the label also carries a real IDN character, so
  // the mapped form is xn-- and the check below passed.
  // Judge the mapping on the raw host: a non-ASCII
  // character whose NFKC form differs from itself
  // refuses typed (write the xn-- form; Ohm/Angstrom
  // signs are canonical singletons onto omega/a-ring,
  // so canonical equivalence alone would pass them).
  // Legit IDN letters are NFKC-stable, decomposed
  // sequences pass per-character, ASCII/xn-- unaffected.
  for (const ch of rawHost) {
    if (ch.codePointAt(0) > 0x7f
        && ch.normalize("NFKC") !== ch) {
      throw bad(deviation);
    }
  }
  // Audit28 platform M2: IDNA mapping divergence, next
  // class. Cherokee labels encode to a DIFFERENT domain
  // under UTS46 (here) than under IDNA2003 nameprep
  // (Python SDK/webhooks); Adlam/Old Hungarian, format/
  // tag characters (Cf/Zl/Zp, variation selectors, tag
  // plane), a leading combining mark, RTL+ASCII-digit
  // labels and non-ASCII digit labels diverge the same
  // way. Refuse the divergent classes typed on every
  // surface -- write the xn-- form. Legit IDN letters,
  // ASCII digits inside an IDN label, ASCII and xn--
  // hosts keep working.
  if (!rawHost.includes(":")) {
    for (const label28 of rawHost.split(/[.\u3002\uff0e\uff61]/)) {
      if (!label28) continue;
      const chars28 = [...label28];
      const rtl28 = chars28.some((ch) => {
        const cp = ch.codePointAt(0);
        return (cp >= 0x590 && cp <= 0x8ff)
          || (cp >= 0xfb1d && cp <= 0xfeff);
      });
      if (/^\p{M}/u.test(label28) || chars28.some((ch) => {
        const cp = ch.codePointAt(0);
        return (cp >= 0x13a0 && cp <= 0x13ff)
          || (cp >= 0xab70 && cp <= 0xabbf)
          || (cp >= 0x1e900 && cp <= 0x1e95f)
          || (cp >= 0x10c80 && cp <= 0x10cff)
          // Audit29 L3 ancient-RTL/Cyrillic-Ext-C/Mende.
          || (cp >= 0x1c80 && cp <= 0x1c8f)
          || (cp >= 0x10800 && cp <= 0x1093f)
          || (cp >= 0x10980 && cp <= 0x10aff)
          || (cp >= 0x10b00 && cp <= 0x10baf)
          || (cp >= 0x10c00 && cp <= 0x10c4f)
          || (cp >= 0x10e80 && cp <= 0x10ebf)
          || (cp >= 0x10f00 && cp <= 0x10f6f)
          || (cp >= 0x10fb0 && cp <= 0x10fff)
          || (cp >= 0x1e800 && cp <= 0x1e8df)
          // Audit31 L6: Hanifi Rohingya (explicit pin;
          // UTS46 already refused it here).
          || (cp >= 0x10d00 && cp <= 0x10d8f)
          // Audit32 L6: Devanagari Ext-B / Gurung Khema /
          // Sidetic / Beria Erfe / Khitan Small (explicit
          // pin; Beria Erfe case-folds to a different
          // domain here, the rest UTS46 already refused).
          || (cp >= 0x11b60 && cp <= 0x11b8f)
          || (cp >= 0x16100 && cp <= 0x1613f)
          || (cp >= 0x10940 && cp <= 0x1097f)
          || (cp >= 0x16ea0 && cp <= 0x16edf)
          || (cp >= 0x18b00 && cp <= 0x18dff)
          // Audit33 L6: Arabic U+0620, NKo tail,
          // newest-script tails (explicit pin;
          // UTS46 already refused typed here).
          || (cp >= 0x620 && cp <= 0x620)
          || (cp >= 0x7ca && cp <= 0x7ea)
          || (cp >= 0x11b90 && cp <= 0x11bbf)
          || (cp >= 0x11be2 && cp <= 0x11bff)
          || (cp >= 0x16140 && cp <= 0x1627f)
          || (cp >= 0x16d70 && cp <= 0x16e3f)
          || (cp >= 0x16ee0 && cp <= 0x16eff)
          || (cp >= 0x11ddc && cp <= 0x11edf)
          || (cp >= 0x1e700 && cp <= 0x1e7df)
          || (cp >= 0x1e5f1 && cp <= 0x1e5fe)
          || (cp >= 0x1e600 && cp <= 0x1e6bf)
          || (cp >= 0x11f11 && cp <= 0x11f11)
          || (cp >= 0x1e4fa && cp <= 0x1e5cf)
          || (cp >= 0xe0000 && cp <= 0xe007f)
          || (cp >= 0xfe00 && cp <= 0xfe0f)
          || (cp >= 0xe0100 && cp <= 0xe01ef)
          || /\p{Cf}|\p{Zl}|\p{Zp}/u.test(ch)
          || (cp > 0x7f && /\p{Nd}/u.test(ch));
      }) || (rtl28 && /[A-Za-z0-9]/.test(label28))) {
        throw bad(deviation);
      }
    }
  }
  const rawLabels = rawHost.replace(/\.$/, "")
    .split(/[.\u3002\uff0e\uff61]/);
  const hostLabels = url.hostname.replace(/\.$/, "").split(".");
  if (rawLabels.some((label, at) =>
        /[^\x00-\x7f]/.test(label)
        && !(hostLabels[at] || "").startsWith("xn--"))) {
    throw bad(deviation);
  }
  // Audit28 platform L2: LDH label validation and
  // unicode-digit final labels (raw host judged, before
  // UTS46 punycoding hides them): ASCII punctuation in
  // a label (x.a!b, x.+, x.1,000) is not a DNS name and
  // an all-Nd final label is a numeric TLD spelling;
  // IDN labels with letters stay legal. IPv6 literals
  // (bracketed raw host with colons) skip this.
  if (!rawHost.includes(":")) {
    if (rawLabels.some((label) =>
          /[\x00-\x2c\x2f\x3a-\x40\x5b-\x60\x7b-\x7f]/
            .test(label))) {
      throw bad("host sahi nahi hai");
    }
    const rawLast = rawLabels[rawLabels.length - 1] || "";
    const isIpv4Literal = rawLabels.length === 4
      && rawLabels.every((label) => /^\d+$/.test(label));
    if (!isIpv4Literal && /^\p{Nd}+$/u.test(rawLast)) {
      throw bad("host sahi nahi hai");
    }
  }
  if (!/^\/*$/.test(url.pathname)) {
    throw bad("path nahi chalega");
  }
  // Audit15 platform L5: port 0 (never connectable), underscore
  // host (not a DNS name) and trailing double dot are refused
  // typed at construction, matching the Python SDK. (IDN hosts
  // are already punycoded by new URL().)
  if (url.port === "0") throw bad("port 0 nahi chalega");
  if (url.hostname.includes("_")) {
    throw bad("host me underscore nahi chalega");
  }
  if (url.hostname.endsWith("..")) throw bad("host sahi nahi hai");
  // Fuzz round 37 (Task 532): bound the DNS name (total <=253,
  // label 1..63, no leading/trailing hyphen) so a huge host is
  // refused typed instead of accepted/echoed whole. IPv6
  // literals (colon) are not DNS names; skip them.
  if (!url.hostname.includes(":")) {
    const dns = url.hostname.replace(/\.$/, "");
    const dnsLabels = dns.split(".");
    if (dns.length > 253 || dnsLabels.some((label) =>
        !label || label.length > 63
        || label.startsWith("-") || label.endsWith("-"))) {
      throw bad("host sahi nahi hai");
    }
    // Audit25 platform L7: numeric final label is not a DNS
    // TLD (example.123). WHATWG URL already refuses it in
    // Node/browsers; refuse explicitly so every runtime
    // agrees. A valid IPv4 literal stays legal.
    const isIpv4 = dnsLabels.length === 4 && dnsLabels.every(
      (label) => /^\d{1,3}$/.test(label) && Number(label) <= 255);
    // Audit27 platform L2: WHATWG URL canonicalises
    // non-canonical IP spellings (0x7f.0.0.1, 0177.0.0.1,
    // 2130706433, 127.1, 0x7f000001) onto 127.0.0.1 --
    // judge the RAW labels and refuse any all-numeric
    // spelling that is not canonical dotted decimal,
    // like the Python SDK/webhooks.
    const numericLabel =
      /^(?:0x[0-9a-f]*|0b[01]*|0o[0-7]*|00x[0-9a-f]+|\+[0-9]+|[0-9]+(?:e[+-]?[0-9]*)?)$/i;
    const rawCanonicalIpv4 = rawLabels.length === 4
      && rawLabels.every((label) =>
        /^\d{1,3}$/.test(label) && Number(label) <= 255
        && (label.length === 1 || !label.startsWith("0")));
    if (!rawCanonicalIpv4 && rawLabels.every(
        (label) => numericLabel.test(label))) {
      throw bad("host sahi nahi hai");
    }
    // Audit26 platform L3: hex-numeric final label
    // (example.0x7f) and alternative-root suffixes
    // (.gnu/.zkey/.bazar/.coin/.emc/.lib/.ncp/.root)
    // refuse too, like webhooks. (.local LAN names stay
    // legal for a self-hosted server; only the
    // alternative roots are refused here.)
    // Audit27 platform L2: next alternative roots and
    // binary/octal/scientific/plus final labels.
    const lastLabel = dnsLabels[dnsLabels.length - 1]
      .toLowerCase();
    if (!isIpv4 && (numericLabel.test(lastLabel)
        || ["gnu", "zkey", "bazar", "coin", "emc", "lib",
            "ncp", "root", "tor", "freenet", "ipfs", "p2p", "web3", "nft", "x", "dao", "blockchain", "bitcoin", "sol", "hns", "kred", "luxe", "bbs", "chan", "cyb", "epic", "fur", "geek", "gopher", "indy", "libre", "micro", "neo", "null", "o", "oss", "oz", "parody", "pirate", "ti", "uu", "ku", "te", "velo", "dns", "glue", "onion-service", "hidden-service", "i2p-service", "garlic", "meshnet", "yggdrasil", "cjdns", "hyperboria", "dn42", "chaosnet", "uucp", "bitnet",
            // Audit28 L2 next roots/services.
            "mesh", "ygg", "chaos", "earn", "pod", "node",
            "namespace", "cluster", "svc", "k8s",
            "kubernetes", "mesos", "nomad", "vault",
            "etcd", "zookeeper", "rabbitmq", "kafka",
            "redis", "postgres", "mysql", "mongo",
            "elasticsearch",
            // Audit29 L2 next roots/services (.ar/.box
            // real public roots stay legal).
            "avax", "bnb", "matic", "polygon", "arb", "base", "sui", "apt",
            "near", "dot", "ksm", "atom", "osmo", "inj", "sei", "tia",
            "hbar", "algo", "xtz", "tezos", "flow", "icp", "kas", "ton",
            "trx", "xrp", "doge", "ltc", "bch", "zec", "xmr", "dash", "fil",
            "storj", "sia", "lokinet", "loki", "snode", "oxen", "hyphanet",
            "retroshare", "tribler", "ipns", "libp2p", "multiaddr", "peer",
            "dweb", "dat", "hyper", "ssb", "scuttlebutt", "nostr", "npub",
            "relay", "matrix", "mastodon", "fediverse", "activitypub",
            "atproto", "bsky", "bluesky", "deployment", "ingress",
            "endpoint", "configmap", "statefulset", "daemonset",
            "replicaset", "cronjob", "container", "sidecar", "istio",
            "envoy", "linkerd", "memcached", "nats", "pulsar", "activemq",
            "artemis", "cassandra", "scylla", "couchdb", "couchbase",
            "neo4j", "arangodb", "influxdb", "clickhouse", "duckdb",
            "sqlite", "mariadb", "percona", "oracle", "sqlserver", "mssql",
            "db2", "sybase", "informix", "firebird", "telekom", "vodafone",
            "airtel", "jio", "bsnl", "tplink", "dlink", "netgear", "asus",
            "linksys", "zyxel", "mikrotik", "ubiquiti", "unifi", "openwrt",
            "pfsense", "opnsense", "synology", "qnap", "mycloud", "seagate",
            "buffalo", "drobo",
            // Audit30 L2 next roots/services (real/public
            // .sky/.ee/.orange/.site/.vet/.sc/.aws/.sites/
            // .etc/.ad/.three/.o2/.tim/.act/.den/.dc/
            // .exchange/.mail/.fly/.render/.pages legal).
            "anon", "darknet", "deepweb", "gnunet", "handshake", "ens",
            "unstoppable", "ada", "xlm", "op", "lens", "farcaster",
            "warpcast", "lemmy", "kbin", "misskey", "pleroma", "akkoma",
            "pixelfed", "peertube", "writefreely", "bookwyrm", "funkwhale", "owncast",
            "jitsi", "nextcloud", "owncloud", "seafile", "syncthing", "resilio",
            "opensearch", "solr", "sphinx", "manticore", "typesense", "meilisearch",
            "algolia", "pinecone", "weaviate", "qdrant", "milvus", "chroma",
            "lancedb", "cockroach", "cockroachdb", "yugabyte", "tidb", "vitess",
            "planetscale", "neon", "supabase", "firebase", "firestore", "dynamodb",
            "cosmosdb", "spanner", "bigtable", "timescale", "questdb", "druid",
            "pinot", "kudu", "hbase", "accumulo", "janusgraph", "tigergraph",
            "memgraph", "falkordb", "surrealdb", "edgedb", "gel", "prisma",
            "drizzle", "hasura", "postgraphile", "graphql", "grpc", "thrift",
            "avro", "protobuf", "zeromq", "zmq", "mqtt", "amqp",
            "stomp", "xmpp", "sip", "webrtc", "rtsp", "rtmp",
            "fritz", "fritzbox", "speedport", "easybox", "connectbox", "homehub",
            "superhub", "virginmedia", "talktalk", "plusnet", "freebox", "livebox",
            "bbox", "sfr", "movistar", "windtre", "fastweb", "hathway",
            "excitel", "tikona", "gtpl", "spectra", "airtelxstream", "jiogigafiber",
            "bsnlftth", "mtnl", "railwire", "alliance", "wishnet", "meghbela",
            "siti", "fastway", "intra", "office", "workgroup", "domain",
            "forest", "sharepoint", "owa", "vpn", "remote", "gateway",
            "router", "modem", "firewall", "proxy", "cache", "smtp",
            "imap", "pop3", "ftp", "sftp", "ssh", "telnet",
            "rdp", "vnc", "citrix", "vmware", "esxi", "vsphere",
            "hyperv", "proxmox", "xenserver", "openstack", "swarm", "marathon",
            "rancher", "openshift", "terraform", "ansible", "puppet", "chef",
            "salt", "jenkins", "gitlab", "github", "bitbucket", "jira",
            "confluence", "bamboo", "teamcity", "circleci", "travis", "azure",
            "gcp", "googlecloud", "amazonaws", "cloudfront", "azurewebsites", "herokuapp",
            "netlify", "vercel", "firebaseapp", "appspot", "cloudfunctions", "workers",
            "r2", "deta", "railway", "koyeb", "cyclic", "glitch",
            "repl", "replit", "codepen", "jsfiddle", "stackblitz", "codesandbox",
            "gitpod", "turso", "upstash", "elastic", "hls",
            // Audit31 L2 service suffixes.
            "wpad", "isatap", "broadcasthost", "teredo", "6to4", "nat64", "dns64", "dhcp", "bootp", "pxe",
            "tftp", "nfs", "smb", "cifs", "afp", "webdav", "caldav", "carddav", "ldap", "ldaps", "kerberos",
            "radius", "tacacs", "snmp", "syslog", "ntp", "mdns", "llmnr", "netbios", "wins", "samba", "cups",
            "ipp", "airprint", "chromecast", "airplay", "dlna", "upnp", "ssdp", "zigbee", "zwave", "matter",
            "homekit", "alexa", "smartthings", "hubitat", "homeassistant", "hass", "openhab", "domoticz",
            "pihole", "adguard", "unbound", "powerdns", "adhoc", "dht", "bittorrent", "hypercore", "element",
            "signal", "telegram", "whatsapp", "threema", "briar", "session", "simplex", "tox", "jami",
            "bigbluebutton", "fidonet", "gemini", "spartan", "nex", "finger", "whois", "daytime", "chargen",
            "echo", "discard", "quote", "systat", "netstat", "systat2", "time2",
            // Audit32 L2 service/device suffixes.
            "lpd", "printer", "scanner", "fax", "voip", "sips", "h323", "mgcp", "rtp", "srtp",
            "turn", "stun", "ice", "dtls", "quic", "capnp", "msgpack", "bson", "cbor", "soap",
            "websocket", "socketio", "postgresql", "mongodb", "duplicati", "restic", "borg",
            "rsync", "rclone", "minio", "ceph", "gluster", "iscsi", "esphome", "tasmota", "shelly",
            "sonoff", "tuya", "smartlife", "yeelight", "lifx", "nanoleaf", "govee", "wiz", "hue",
            "tradfri", "ring", "nest", "arlo", "wyze", "blink", "eufy", "reolink", "hikvision",
            "dahua", "axis", "frigate", "blueiris", "zoneminder", "motioneye", "shinobi",
            "scrypted", "homebridge", "hoobs", "hyperion", "wled", "ledfx", "xlights", "falcon",
            "kulp",
            // Audit33 L2 service/device suffixes (+i2p parity).
            "snmptrap", "cast", "miracast", "bluetooth", "thread", "ifttt", "zapier", "nodered",
            "jeedom", "fhem", "iobroker", "technitium", "blocky", "dnsmasq", "squid", "privoxy",
            "jabber", "irc", "znc", "mumble", "murmur", "teamspeak", "mattermost", "rocket",
            "zulip", "bacnet", "modbus", "opcua", "profinet", "ethercat", "canopen", "knx", "dali",
            "enocean", "insteon", "lutron", "crestron", "control4", "aqara", "mijia", "roomba",
            "irobot", "ecovacs", "roborock", "dreame", "lockly", "august", "schlage", "kwikset",
            "ultraloq", "ecobee", "honeywell", "sensi", "emerson", "venstar", "aprilaire",
            "carrier", "trane", "lennox", "goodman", "rheem", "york", "asustor", "terramaster",
            "lacie", "sandisk", "kingston", "crucial", "belkin", "amplifi", "eero", "orbi",
            "velop", "deco", "archer", "nighthawk", "ruckus", "aruba", "meraki", "libsql", "trino",
            "presto", "spark", "hadoop", "hdfs", "hive", "impala", "aerospike", "gitea", "forgejo",
            "gogs", "sourcehut", "pagure", "phabricator", "gerrit", "appveyor", "concourse",
            "drone", "woodpecker", "argocd", "flux", "spinnaker", "rundeck", "pulumi", "vagrant",
            "packer", "redpanda", "airflow", "prefect", "dagster", "luigi", "supervisor", "monit",
            "nagios", "zabbix", "icinga", "sensu", "prometheus", "grafana", "graphite", "telegraf",
            "victoriametrics", "thanos", "tempo", "jaeger", "zipkin", "splunk", "graylog",
            "fluentd", "fluentbit", "logstash", "kibana", "filebeat", "metricbeat", "dovecot",
            "postfix", "exim", "sendmail", "zimbra", "mailcow", "mailu", "modoboa", "iredmail",
            "exchange", "autodiscover", "activesync", "onedrive", "openmeetings", "gotomeeting",
            "bluejeans", "chime", "roku", "firetv", "appletv", "androidtv", "googletv", "shield",
            "mibox", "i2p",
            // Audit34 L2 service/device suffixes (docker stays SDK LAN, webhook refuses).
            "wemo", "kasa", "tapo", "meross", "switchbot", "amcrest", "lorex", "swann", "hanwha",
            "uniview", "tiandy", "geovision", "vivotek", "mobotix", "pelco", "avigilon",
            "milestone", "genetec", "fortinet", "fortigate", "paloalto", "sonicwall", "watchguard",
            "sophos", "checkpoint", "juniper", "cisco", "arista", "canon", "epson", "brother",
            "lexmark", "ricoh", "xerox", "kyocera", "konica", "zebra", "datalogic", "cognex",
            "keyence", "wago", "beckhoff", "abb", "schneider", "rockwell", "omron", "fanuc",
            "kuka", "yaskawa", "dobot", "vespa", "riak", "leveldb", "rocksdb", "snowflake",
            "bigquery", "redshift", "databricks", "kinesis", "pubsub", "eventhub", "servicebus",
            "sqs", "sns", "coap", "podman", "containerd", "portainer", "helm",
            "kustomize", "skaffold", "buildkite", "earthly", "dagger", "bazel", "gradle", "maven",
            "nuget", "npm", "yarn", "pnpm", "bun", "deno", "datadog", "newrelic", "dynatrace",
            "appdynamics", "sumologic", "loggly", "papertrail", "vector", "sentry", "rollbar",
            "bugsnag", "honeybadger", "logrocket", "fullstory", "hotjar", "mixpanel", "amplitude",
            "segment", "heap", "pendo", "slack", "discord", "guilded", "revolt", "wire", "viber",
            "wechat", "kakao", "zalo", "plex", "jellyfin", "emby", "kodi", "vlc", "ffmpeg", "obs",
            "twitch", "youtube", "vimeo", "bilibili", "kick", "rumble", "navidrome", "airsonic",
            "subsonic", "mopidy", "volumio", "sonos", "bose", "denon", "marantz", "yamaha",
            // Audit35 L2 service/device suffixes.
            "homey", "vera", "fibaro", "aeotec", "zooz", "inovelli",
            "caseta", "leviton", "geeni", "feit", "cync", "sony",
            "jvc", "kenwood", "integra", "anthem", "arcam", "nad",
            "cambridge", "rotel", "parasound", "emotiva", "svs", "klipsch",
            "polk", "paradigm", "focal", "kef", "elac", "wharfedale",
            "tannoy", "harbeth", "spendor", "proac", "atc", "pmc",
            "genelec", "krk", "mackie", "presonus", "behringer", "focusrite",
            "motu", "rme", "antelope", "audient", "ssl", "neve",
            "hassio", "lexar", "adata", "corsair", "edgerouter", "edgeswitch",
            "airmax", "airfiber", "nanostation", "routeros", "chr", "omada",
            "vigi", "readynas", "rog", "zenwifi", "lyra", "covr",
            "nebula", "multy", "engenius", "cambium", "cnmaestro", "cnwave",
            "epmp", "radwin", "siklu", "etherhaul", "wireguard", "pritunl",
            "outline", "shadowsocks", "v2ray", "xray", "trojan", "hysteria",
            "tuic", "naiveproxy", "singbox", "clash", "mihomo", "surge",
            "quantumult", "loon", "stash", "shadowrocket", "openvpnas", "fortimanager",
            "fortianalyzer", "panorama", "prismaaccess", "gskill", "teamgroup", "pny",
            "western-digital", "definitive", "bowers", "wilkins", "qacoustics", "monitor-audio",
            "adam-audio", "universal-audio", "apollo", "empirical-labs", "distressor", "pultec",
            "fairchild", "hanwha-techwin", "samsung",
            "onkyo", "pioneer", "jbl",
            // Audit36 L2 service/device + LAN/alt-root suffixes.
            "sengled", "ewelink", "loxone", "savant", "elan", "urc", "rti", "alarmdotcom",
            "adt", "vivint", "simplisafe", "wisenet", "idis", "exacq", "nightowl", "zmodo",
            "resideo", "daikin", "mitsubishi", "fujitsu", "haier", "midea", "gree", "aux",
            "hisense", "tcl", "vizio", "harman", "devialet", "naim", "linn", "bluesound",
            "wiim", "auralic", "lumin", "ddwrt", "untangle", "barracuda", "extreme", "brocade",
            "dell", "hpe", "lenovo", "supermicro", "gigabyte", "asrock", "msi", "evga",
            "zotac", "sapphire", "xfx", "powercolor", "lg", "bosch", "panasonic", "toshiba",
            "hitachi", "priv", "home", "lan", "local", "internal", "intranet", "corp", "arpa",
            "onion", "bit", "eth", "crypto", "zil", "wallet", "private", "localdomain",
            ].includes(lastLabel))) {
      throw bad("host sahi nahi hai");
    }
    if (!isIpv4 && embeddedPrivateHost(dns)) {
      throw bad("host sahi nahi hai");
    }
    if (!isIpv4 && audit37HostBlocked(dns)) {
      throw bad("host sahi nahi hai");
    }
  }
  const scheme = url.protocol.slice(0, -1);
  if (scheme === "http" && !isLoopbackHost(url.hostname)) {
    throw new ValidationError(
      `baseUrl http://${url.host} loopback nahi hai — password/session/` +
      `API key cleartext jayenge. https use karo, ya server isi machine ` +
      `par hai to http://127.0.0.1 / http://localhost / http://[::1] ` +
      `use karo / plain http is loopback-only; use https for ${url.host}`,
      { code: "insecure_base_url" });
  }
  return { baseUrl: `${scheme}://${url.host}`, scheme, host: url.hostname };
}

/**
 * Session-token / API-key option values must not be able to inject
 * extra cookies or headers (Audit4 M2): no ";", whitespace or
 * control characters. Returns the value unchanged.
 */
function checkSecretValue(value, what) {
  // Audit25 platform L4: cap like the Python SDK (4096) -- a
  // 100,000-char apiKey was accepted whole.
  if (typeof value !== "string" || value === ""
      || value.length > 4096
      || /[;\s\u0000-\u001f\u007f]/.test(value)) {
    throw new ValidationError(
      `${what} khali nahi ho sakta aur usme ; ya whitespace nahi chalega / ` +
      `${what} must be a non-empty string without ";" or whitespace`,
      { code: "invalid_option" });
  }
  return value;
}

const SESSION_COOKIE = "gb_session";
const HOST_SESSION_COOKIE = "__Host-gb_session";

/** RFC 6265 path-match: /admin matches /admin and /admin/x, not /administrator. */
function cookiePathMatches(cookiePath, requestPath) {
  if (!cookiePath || cookiePath === "/") return true;
  if (requestPath === cookiePath) return true;
  return requestPath.startsWith(cookiePath)
    && (cookiePath.endsWith("/") || requestPath[cookiePath.length] === "/");
}

function hasOnlyFiniteNumbers(value) {
  if (typeof value === "number") return Number.isFinite(value);
  if (Array.isArray(value)) return value.every(hasOnlyFiniteNumbers);
  if (value && typeof value === "object") {
    return Object.values(value).every(hasOnlyFiniteNumbers);
  }
  return true;
}

// Audit4 L6: per-call opts may carry only these keys. Anything else
// (body/query/rawBody/...) in a caller-spread object is ignored, and
// each method applies its own body/query after the picked opts.
const FORBIDDEN_HEADERS = new Set(["authorization", "cookie", "x-csrf-token"]);
// RFC 9110 field-name token; fetch rejects anything else with a
// raw TypeError at request time (Audit13 L8).
const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
// Field values: no controls (CR/LF/NUL are request-splitting),
// no DEL, and nothing above U+00FF (fetch ByteString conversion
// would throw raw). HTAB and obs-text (U+0080..U+00FF) stay legal.
const HEADER_VALUE_BAD_RE = /[\u0000-\u0008\u000a-\u001f\u007f\u0100-\uffff]/;

function checkExtraHeaders(headers, where) {
  if (!headers) return {};
  if (typeof headers !== "object" || Array.isArray(headers)) {
    throw new ValidationError(`${where} headers object hona chahiye`,
      { code: "invalid_headers" });
  }
  // Audit13 L8: validate name AND value here, typed, instead of
  // accepting " authorization" / "Bad Header" / CRLF values at
  // construction and dying with fetch's raw TypeError on the
  // first request. Returns a validated copy, so a getter/proxy
  // cannot change values between check and send.
  let entries;
  try {
    entries = Object.entries(headers);
  } catch {
    throw new ValidationError(
      `${where} headers padhe nahi ja sake / ${where} headers ` +
      "could not be read", { code: "invalid_headers" });
  }
  const checked = {};
  for (const [name, value] of entries) {
    if (FORBIDDEN_HEADERS.has(name.trim().toLowerCase())) {
      throw new ValidationError(
        `${where} me ${JSON.stringify(name)} header nahi de sakte — ` +
        `auth headers SDK khud sambhalta hai / ` +
        `${JSON.stringify(name)} must not be set via ${where}`,
        { code: "forbidden_header" });
    }
    if (!HEADER_NAME_RE.test(name)) {
      throw new ValidationError(
        `${where} header naam sahi nahi hai: ${JSON.stringify(name)} / ` +
        `invalid header name in ${where}: ${JSON.stringify(name)}`,
        { code: "invalid_headers" });
    }
    if (typeof value !== "string" || HEADER_VALUE_BAD_RE.test(value)) {
      throw new ValidationError(
        `${where} header ${JSON.stringify(name)} ki value sahi nahi ` +
        `hai / invalid value for header ${JSON.stringify(name)} ` +
        `in ${where}`, { code: "invalid_headers" });
    }
    checked[name] = value;
  }
  return checked;
}

function pickRequestOpts(opts = {}) {
  if (!opts || typeof opts !== "object") return {};
  const picked = {};
  if (opts.signal !== undefined) picked.signal = opts.signal;
  if (opts.timeoutMs !== undefined) picked.timeoutMs = opts.timeoutMs;
  if (opts.maxResponseBytes !== undefined) {
    picked.maxResponseBytes = opts.maxResponseBytes;
  }
  if (opts.headers !== undefined) {
    picked.headers = checkExtraHeaders(opts.headers, "opts");
  }
  return picked;
}

// Audit4 L2: explicit API-key route allowlist (server contract,
// Task 33) instead of a "/api/v1/tables" prefix. Admin routes stay
// included because the server deliberately accepts admin-scoped
// keys there; scopes are enforced server-side. Unknown/future
// sub-routes under /tables do NOT receive the key.
const API_KEY_ROUTE_RE = new RegExp(
  "^/api/v1/tables(?:" +
  "|/[a-z][a-z0-9_]{0,62}(?:/permissions" +
  "|/rows(?:/[^/]+)?" +
  "|/reference-options/[^/]+" +
  "|/import(?:/preview)?" +
  "|/export(?:\\.csv)?" +
  ")?)?$");

function isApiKeyRoute(path) {
  return API_KEY_ROUTE_RE.test(String(path));
}

// -------------------------------------------------------------- SSE parse

/**
 * Incremental Server-Sent Events frame parser (spec-shaped, no deps).
 * Feed it string chunks of any size; it returns complete events:
 *   { id, event, data, retry }  — data is JSON-parsed when possible,
 *   otherwise the raw string. Heartbeat/comment lines (": ...") are skipped.
 * Server `retry:` hints are clamped to 250..30000 ms (Audit4 M4).
 * One buffered line/event is capped (default 1 MiB, Audit4 M6):
 * past the cap push()/end() throw ProtocolError
 * (code "sse_event_too_large") and the caller drops the connection.
 * Only the newest chunk is scanned for line breaks — buffered
 * partial lines are kept as parts, never rescanned (no O(n^2)).
 */
export class SSEParser {
  #maxEventBytes;
  #lineParts = [];
  #lineBytes = 0;
  #skipLf = false;      // previous chunk ended on \r; swallow one \n
  #dataLines = [];
  #dataBytes = 0;
  #event = null;
  #id = null;
  #retry = null;

  constructor({ maxEventBytes = DEFAULT_MAX_SSE_EVENT_BYTES } = {}) {
    this.#maxEventBytes = checkCap(maxEventBytes, "maxSseEventBytes");
  }

  #tooLarge() {
    return new ProtocolError(
      `Realtime event bahut bada hai (>${this.#maxEventBytes} bytes) / ` +
      `SSE line/event exceeds the ${this.#maxEventBytes}-byte cap`,
      { code: "sse_event_too_large" });
  }

  #appendLinePart(part) {
    if (!part) return;
    this.#lineBytes += utf8ByteLength(part);
    if (this.#lineBytes + this.#dataBytes > this.#maxEventBytes) {
      throw this.#tooLarge();
    }
    this.#lineParts.push(part);
  }

  #takeLine() {
    const line = this.#lineParts.join("");
    this.#lineParts = [];
    this.#lineBytes = 0;
    return line;
  }

  push(chunk) {
    const text = String(chunk);
    const events = [];
    let start = 0;
    if (this.#skipLf) {
      if (text.startsWith("\n")) start = 1;
      this.#skipLf = false;
    }
    // Cache the next \r / \n positions so a chunk with many lines
    // of one kind never rescans the rest for the other (no O(n^2)).
    let nextLf = text.indexOf("\n", start);
    let nextCr = text.indexOf("\r", start);
    while (start < text.length) {
      if (nextLf !== -1 && nextLf < start) nextLf = text.indexOf("\n", start);
      if (nextCr !== -1 && nextCr < start) nextCr = text.indexOf("\r", start);
      let idx;
      if (nextLf === -1) idx = nextCr;
      else if (nextCr === -1) idx = nextLf;
      else idx = Math.min(nextLf, nextCr);
      if (idx === -1) {
        this.#appendLinePart(text.slice(start));
        break;
      }
      this.#appendLinePart(text.slice(start, idx));
      const ev = this.#line(this.#takeLine());
      if (ev) events.push(ev);
      if (text[idx] === "\r") {
        if (idx + 1 < text.length) {
          start = idx + (text[idx + 1] === "\n" ? 2 : 1);
        } else {
          this.#skipLf = true; // \r at chunk end; a following \n is the same break
          start = idx + 1;
        }
      } else {
        start = idx + 1;
      }
    }
    return events;
  }

  /** Flush at end of stream: dispatch a final event without trailing blank line. */
  end() {
    const events = [];
    this.#skipLf = false;
    if (this.#lineParts.length) {
      const ev = this.#line(this.#takeLine());
      if (ev) events.push(ev);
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
      case "data": {
        this.#dataBytes += utf8ByteLength(value) + 1;
        if (this.#dataBytes > this.#maxEventBytes) throw this.#tooLarge();
        this.#dataLines.push(value);
        break;
      }
      case "event": this.#event = value; break;
      case "id": if (!value.includes("\0")) this.#id = value; break;
      case "retry": {
        // Spec: digits only. Clamp so a hostile/buggy hint can
        // neither tight-loop nor overflow setTimeout (Audit4 M4).
        if (/^\d+$/.test(value)) {
          this.#retry = clampSseRetry(Number(value));
        }
        break;
      }
      default: break; // unknown fields ignored, per SSE spec
    }
    return null;
  }

  #dispatch() {
    if (this.#dataLines.length === 0 && this.#event === null) {
      this.#retry = null;
      this.#dataBytes = 0;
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
    this.#dataBytes = 0;
    this.#event = null;
    this.#retry = null;
    // #id persists across events (Last-Event-ID semantics).
    return ev;
  }
}

/** Parse a complete SSE text block into events (convenience over SSEParser). */
export function parseSSE(text, options = {}) {
  const parser = new SSEParser(options);
  return [...parser.push(String(text).replace(/^\uFEFF/, "")), ...parser.end()];
}

// ----------------------------------------------------------------- client

export class GharBaseClient {
  /**
   * @param {object} [options]
   * @param {string} [options.baseUrl=""]  e.g. "http://127.0.0.1:8765"
   *   or "https://example.com". Empty = same origin (browser); Node
   *   needs an absolute URL. Origin only: no userinfo/query/fragment/
   *   path, and plain http is loopback-only (Audit4 M3).
   * @param {string} [options.token]   Session token to resume (sent as
   *   the gb_session cookie; CSRF fetched lazily via /auth/me).
   *   Must not contain ";" or whitespace.
   * @param {string} [options.apiKey]  Sent as Authorization: Bearer
   *   on table routes only; scopes enforced server-side (Task 33).
   *   Cleared by logout() and by an MFA-required login (M1);
   *   re-enable with setApiKey().
   * @param {Function} [options.fetch] Custom fetch (tests, proxies).
   * @param {string} [options.credentials="include"] fetch credentials mode.
   * @param {number} [options.timeoutMs=30000] Per-request timeout
   *   bounding connect + headers + whole non-SSE body (SSE:
   *   connect/headers only); 0 = none. Timeout != not-committed.
   * @param {number} [options.maxResponseBytes=16777216] Cap for one
   *   buffered response body (JSON, error, file download, CSV export).
   * @param {number} [options.maxSseEventBytes=1048576] Cap for one
   *   buffered SSE line/event.
   * @param {number} [options.maxUploadBytes=10485760] Cap for one
   *   upload body, checked before reading/sending (Audit10 L8);
   *   a per-call files.upload(..., {maxUploadBytes}) overrides it.
   * @param {object} [options.headers] Extra headers on every request.
   *   Authorization/Cookie/X-CSRF-Token are refused (Audit4 L6):
   *   auth headers are SDK-managed and route-scoped.
   */
  constructor(options = {}) {
    // Audit25 platform L4: unknown options refuse typed,
    // never silently ignore -- {baseURL: ...} used the
    // same-origin default, {api_key: ...} dropped the key,
    // {timeout: 1} ignored the timeout. A typo must fail
    // at construction, like Python kwargs.
    if (!options || typeof options !== "object"
        || Array.isArray(options)) {
      throw new ValidationError(
        "options object hona chahiye / options must be an object",
        { code: "invalid_option" });
    }
    const knownOptions = new Set([
      "baseUrl", "token", "apiKey", "fetch", "credentials",
      "timeoutMs", "headers", "maxResponseBytes",
      "maxSseEventBytes", "maxUploadBytes",
    ]);
    let optionKeys;
    try {
      optionKeys = Reflect.ownKeys(options);
    } catch {
      throw new ValidationError(
        "options padhe nahi ja sake / options could not be read",
        { code: "invalid_option" });
    }
    const unknownOptions = optionKeys.filter(
      (key) => typeof key !== "string" || !knownOptions.has(key));
    if (unknownOptions.length) {
      const shown = unknownOptions.slice(0, 4).map(
        (key) => JSON.stringify(String(key).slice(0, 64))).join(", ");
      throw new ValidationError(
        `options me anjaan field hai: ${shown} -- sahi naam ` +
        "baseUrl/token/apiKey/fetch/credentials/timeoutMs/" +
        "headers/maxResponseBytes/maxSseEventBytes/" +
        `maxUploadBytes hain / unknown option(s): ${shown}`,
        { code: "invalid_option" });
    }
    const {
      baseUrl = "", token = null, apiKey = null,
      fetch: fetchImpl = globalThis.fetch,
      credentials = "include", timeoutMs = 30_000, headers = {},
      maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES,
      maxSseEventBytes = DEFAULT_MAX_SSE_EVENT_BYTES,
      maxUploadBytes = DEFAULT_MAX_UPLOAD_BYTES,
    } = options;
    if (typeof fetchImpl !== "function") {
      throw new ValidationError(
        "fetch nahi mila — browser ya Node 18+ chahiye / fetch is required (browser or Node 18+)",
        { code: "fetch_missing" });
    }
    const parsedBase = parseBaseUrl(baseUrl);
    this.baseUrl = parsedBase.baseUrl;
    this._baseScheme = parsedBase.scheme;   // null = same origin
    this._baseHost = parsedBase.host;
    this._fetch = fetchImpl;
    this._credentials = credentials;
    this._timeoutMs = checkTimeoutMs(timeoutMs);
    this._maxResponseBytes = checkCap(maxResponseBytes, "maxResponseBytes");
    this._maxSseEventBytes = checkCap(maxSseEventBytes, "maxSseEventBytes");
    this._maxUploadBytes = checkCap(maxUploadBytes, "maxUploadBytes");
    this._extraHeaders = { ...checkExtraHeaders(headers, "constructor") };
    this._apiKey = apiKey === null || apiKey === undefined || apiKey === ""
      ? null : checkSecretValue(apiKey, "apiKey");
    // Node cookie jar (browser: HttpOnly). Only the session cookie
    // names are ever stored, with Path/Secure/Expires honoured (M2):
    // name -> {value, path, secure, domain, expiresAt}
    this._cookies = new Map();
    if (token !== null && token !== undefined) this.setToken(token);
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

  /**
   * In-memory session token, if any (never persisted by the SDK).
   * Canonical name wins (Audit4 M2): on https the __Host- cookie,
   * on http only the plain cookie.
   */
  get token() {
    this._pruneCookies();
    if (this._effectiveScheme() === "https") {
      return this._cookies.get(HOST_SESSION_COOKIE)?.value
        ?? this._cookies.get(SESSION_COOKIE)?.value ?? null;
    }
    return this._cookies.get(SESSION_COOKIE)?.value ?? null;
  }

  /** Resume/replace the session token (plain cookie, Path=/).
   *  null/"" clears both session cookie names. Values containing
   *  ";" or whitespace are rejected (cookie injection, M2). */
  setToken(token) {
    if (token === null || token === undefined || token === "") {
      this._cookies.delete(SESSION_COOKIE);
      this._cookies.delete(HOST_SESSION_COOKIE);
      return;
    }
    checkSecretValue(token, "token");
    this._cookies.delete(HOST_SESSION_COOKIE);
    this._cookies.set(SESSION_COOKIE, {
      value: token, path: "/", secure: false, domain: null, expiresAt: null,
    });
  }

  /** Set/replace the table-route API key; null/"" clears it. */
  setApiKey(apiKey) {
    this._apiKey = apiKey === null || apiKey === undefined || apiKey === ""
      ? null : checkSecretValue(apiKey, "apiKey");
  }

  /** Drop the API key: table requests send no Authorization after
   *  this (also done by logout() and MFA-required login, M1). */
  clearApiKey() {
    this._apiKey = null;
  }

  /** True while an API key is configured (value never exposed). */
  get hasApiKey() { return this._apiKey !== null; }

  _effectiveScheme() {
    if (this._baseScheme) return this._baseScheme;
    // Same origin: the page's scheme in a browser, else unknown.
    const protocol = globalThis.location?.protocol;
    if (protocol === "https:" || protocol === "http:") {
      return protocol.slice(0, -1);
    }
    return null;
  }

  _pruneCookies(now = Date.now()) {
    for (const [name, entry] of this._cookies) {
      if (entry.expiresAt !== null && entry.expiresAt <= now) {
        this._cookies.delete(name);
      }
    }
  }

  // ---------------------------------------------------------- auth

  async health(opts = {}) {
    return this._request("GET", "/api/v1/health", { ...pickRequestOpts(opts) });
  }

  async setupStatus(opts = {}) {
    return this._request("GET", "/api/v1/setup/status", { ...pickRequestOpts(opts) });
  }

  /** Create the first admin with the one-time setup token the server
   *  prints on its console; logs the new admin in. Returns user. */
  async setup(email, password, setupToken, opts = {}) {
    if (!email || !password || !setupToken) {
      throw new ValidationError("Email, password aur setup token teeno chahiye / email, password and setup token are required",
        { code: "invalid_setup_shape" });
    }
    // Audit4 L5: like login(), drop stale auth first so a failed
    // setup cannot leave the old session/user in place, and the
    // setup request itself carries no old cookie/CSRF.
    this._clearAuthState();
    const data = await this._request("POST", "/api/v1/setup",
      { ...pickRequestOpts(opts), body: { email, password, setup_token: setupToken } });
    this._captureAuth(data);
    return this.user;
  }

  _clearAuthState({ clearApiKey = false } = {}) {
    this._cookies.clear();
    this._csrfToken = null;
    this.user = null;
    // Audit4 M1: logout / MFA-pending must not leave the scoped
    // API key working behind a "logged out" client.
    if (clearApiKey) this.clearApiKey();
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
   * (.challengeToken, .expiresAt; local auth state AND any API
   * key are cleared so no stale session/key can be mistaken for
   * this login — setApiKey() again after MFA if key access is
   * still wanted) and the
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
      { ...pickRequestOpts(requestOpts), body: { email, password } });
    if (data && typeof data === "object" && data.mfa_required) {
      const challengeToken = data.challenge_token;
      if (typeof challengeToken !== "string" || !challengeToken) {
        throw new ProtocolError(
          "Server ne mfa_required bheja par challenge_token nahi",
          { code: "bad_envelope", status: 200 });
      }
      // No session was minted; drop stale local auth (Node jar /
      // token / user) AND the API key (Audit4 M1) so neither can
      // pose as this pending login.
      this._clearAuthState({ clearApiKey: true });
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
      { ...pickRequestOpts(opts),
        body: { challenge_token: challengeToken.trim(), code: checked } });
    this._captureAuth(data);
    return data;
  }

  /** Short alias, same second step. */
  async loginMfa(challengeToken, code, opts = {}) {
    return this.completeMfaLogin(challengeToken, code, opts);
  }

  /** Log out; local session/CSRF/user AND the API key are cleared
   *  even if the server call fails (Audit4 M1). The server error
   *  still propagates. setApiKey() re-enables key access. */
  async logout(opts = {}) {
    try {
      return await this._request("POST", "/api/v1/auth/logout", { ...pickRequestOpts(opts) });
    } finally {
      this._clearAuthState({ clearApiKey: true });
    }
  }

  async me(opts = {}) {
    const data = await this._request("GET", "/api/v1/auth/me", { ...pickRequestOpts(opts) });
    this._captureAuth(data);
    return this.user;
  }

  _captureAuth(data) {
    if (data && typeof data === "object") {
      if (data.csrf_token) this._csrfToken = data.csrf_token;
      if (data.user) this.user = data.user;
      const token = data.token ?? data.session_token ?? null;
      if (token) {
        // A server token with ";" / whitespace would inject extra
        // cookies into the jar; refuse it as a protocol violation.
        try { this.setToken(token); } catch {
          throw new ProtocolError(
            "Server ka session token sahi shape me nahi hai / malformed session token in response",
            { code: "bad_envelope", status: 200 });
        }
      }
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
    const data = await this._request("GET", "/api/v1/tables", { ...pickRequestOpts(opts) });
    return data?.tables ?? data;
  }

  /** Admin: create a table. columns: [{name, type, required?, unique?}]
   *  with server types text/int/real/bool/datetime/json. */
  async createTable(name, columns, opts = {}) {
    checkTableName(name);
    const data = await this._request("POST", "/api/v1/tables",
      { ...pickRequestOpts(opts), body: { name, columns } });
    return data?.table ?? data;
  }

  async describeTable(name, opts = {}) {
    checkTableName(name);
    const data = await this._request("GET",
      `/api/v1/tables/${name}`, { ...pickRequestOpts(opts) });
    return data?.table ?? data;
  }

  async setTablePermissions(name,
      { readRule, writeRule, ownerOnly, adminPassword } = {}, opts = {}) {
    checkTableName(name);
    const body = {};
    if (readRule !== undefined) body.read_rule = readRule;
    if (writeRule !== undefined) body.write_rule = writeRule;
    if (ownerOnly !== undefined) body.owner_only = ownerOnly;
    // Audit8 M1: widening needs the admin password (step-up).
    if (adminPassword !== undefined) body.admin_password = adminPassword;
    const data = await this._request("PATCH",
      `/api/v1/tables/${name}/permissions`, { ...pickRequestOpts(opts), body });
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
        return client._request("GET", base, { ...pickRequestOpts(opts), query });
      },
      async *listAll({ pageSize = 100, filters, sort,
          maxPages = DEFAULT_MAX_PAGES, ...opts } = {}) {
        // Keyset cursor when the server provides one (deep pages stay
        // index seeks); offset fallback for old servers.
        // Audit10 L7: bounded by maxPages (default 10,000 pages;
        // pass null explicitly for unbounded) so a buggy/hostile
        // server returning ever-incrementing cursors cannot loop
        // forever (seenCursors is bounded by the same cap).
        const pageBound = checkMaxPages(maxPages);
        let offset = 0;
        let cursor;
        const seenCursors = new Set();
        let pages = 0;
        for (;;) {
          if (pageBound !== null && pages >= pageBound) {
            throw new ProtocolError(
              `listAll ${pageBound} pages se aage gaya / ` +
              "pagination page bound exceeded (maxPages)",
              { code: "max_pages_exceeded" });
          }
          pages += 1;
          const page = await this.list(
            { filters, sort, limit: pageSize, offset, cursor,
              ...pickRequestOpts(opts) });
          const rows = page?.rows ?? [];
          yield* rows;
          if (rows.length === 0) return;
          if (page?.next_cursor) {
            // Audit4 L7: a repeating cursor would loop forever.
            const key = String(page.next_cursor);
            if (seenCursors.has(key)) {
              throw new ProtocolError(
                "Server ne wahi cursor dobara bheja / repeating pagination cursor",
                { code: "repeating_cursor" });
            }
            seenCursors.add(key);
            cursor = page.next_cursor; offset = 0; continue;
          }
          if (page && "next_cursor" in page) return;
          offset += rows.length;
          if (offset >= (page?.total ?? offset)) return;
        }
      },
      async get(id, opts = {}) {
        const data = await client._request("GET",
          `${base}/${checkRowId(id)}`, { ...pickRequestOpts(opts) });
        return data?.row ?? data;
      },
      async create(row, opts = {}) {
        const data = await client._request("POST", base,
          { ...pickRequestOpts(opts), body: row });
        return data?.row ?? data;
      },
      async update(id, patch, opts = {}) {
        const data = await client._request("PATCH",
          `${base}/${checkRowId(id)}`, { ...pickRequestOpts(opts), body: patch });
        return data?.row ?? data;
      },
      async delete(id, opts = {}) {
        return client._request("DELETE", `${base}/${checkRowId(id)}`, { ...pickRequestOpts(opts) });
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
      { ...pickRequestOpts(opts), query: q });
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
      `/api/v1/tables/${table}/import/preview`, { ...pickRequestOpts(opts), body });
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
      `/api/v1/tables/${table}/import`, { ...pickRequestOpts(opts), body });
    return data?.import ?? data;
  }

  /** Upload + import in one call. source: Blob/File/{blob,name}/
   *  Uint8Array/ArrayBuffer (filename must end .csv).
   *  {previewOnly:true} uploads and dry-runs only. */
  async importCsvFile(table, source, { filename = "import.csv", mapping, mode, previewOnly = false, maxUploadBytes, ...opts } = {}) {
    const picked = pickRequestOpts(opts);
    const record = await this.files.upload(source,
      { filename, maxUploadBytes, ...picked });
    if (previewOnly) return this.previewCsvImport(table, record.id, { mapping, ...picked });
    return this.importCsv(table, record.id, { mapping, mode, ...picked });
  }

  /**
   * Formula-safe CSV export (Task 103). Returns {blob, text,
   * filename, exportedRows, totalRows, truncated} — truncation
   * (10,000-row / 16 MiB caps) is reported, never silent.
   * Hidden columns never exported to members. The body is held
   * in memory under the maxResponseBytes cap (default 16 MiB,
   * Audit4 M6); past it ProtocolError is thrown. There is no
   * streaming-to-disk API in the JS SDK.
   */
  async exportCsv(table, opts = {}) {
    checkTableName(table);
    const handle = await this._performFetch("GET",
      `/api/v1/tables/${table}/export.csv`, pickRequestOpts(opts));
    const res = handle.res;
    if (!res.ok) throw await this._errorFromResponse(handle);
    const bytes = await handle.bytes();
    const blob = new Blob([bytes],
      { type: res.headers.get("content-type") ?? "text/csv" });
    const intHeader = (name) => {
      const v = Number.parseInt(res.headers.get(name), 10);
      return Number.isInteger(v) ? v : null;
    };
    return {
      blob,
      text: new TextDecoder().decode(bytes).replace(/^\uFEFF/, ""),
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
    return this._request("GET", "/api/v1/webhooks", { ...pickRequestOpts(opts) });
  }

  /**
   * Create a webhook endpoint (admin). url must be public HTTPS
   * (SSRF rules server-side). Returns {webhook, signing_secret,
   * warning_*} — secret shown exactly once; copy it now, never
   * log it. Payloads carry only id + configured fields; hidden
   * columns never leave, even if configured.
   */
  async createWebhook(name, url,
      { events, tables, fields, adminPassword } = {}, opts = {}) {
    const body = { name, url };
    if (events !== undefined) body.events = events;
    if (tables !== undefined) body.tables = tables;
    if (fields !== undefined) body.fields = fields;
    // Audit8 M1: creating an exfil endpoint needs step-up.
    if (adminPassword !== undefined) body.admin_password = adminPassword;
    return this._request("POST", "/api/v1/webhooks", { ...pickRequestOpts(opts), body });
  }

  /** {webhook, deliveries} for one endpoint (admin). */
  async getWebhook(id, opts = {}) {
    return this._request("GET", `/api/v1/webhooks/${checkRowId(id)}`, { ...pickRequestOpts(opts) });
  }

  /** Patch name/url/events/tables/fields/enabled (admin). */
  async updateWebhook(id, changes = {}, opts = {}) {
    const allowed = new Set(["name", "url", "events", "tables",
      "fields", "enabled", "admin_password"]);
    const keys = Object.keys(changes);
    if (!keys.length || keys.some((k) => !allowed.has(k))) {
      throw new ValidationError(
        `updateWebhook keys ${[...allowed].join(", ")} mein se hon`,
        { code: "invalid_webhook_change" });
    }
    const data = await this._request("PATCH",
      `/api/v1/webhooks/${checkRowId(id)}`, { ...pickRequestOpts(opts), body: changes });
    return data?.webhook ?? data;
  }

  // Audit9 L6: delete/rotate/test need step-up -- pass
  // opts.adminPassword (sent as admin_password in the body).
  async deleteWebhook(id, opts = {}) {
    const body = opts.adminPassword !== undefined
      ? { admin_password: opts.adminPassword } : {};
    return this._request("DELETE", `/api/v1/webhooks/${checkRowId(id)}`,
      { ...pickRequestOpts(opts), body });
  }

  /** New signing secret, shown once; old stops immediately. */
  async rotateWebhookSecret(id, opts = {}) {
    const body = opts.adminPassword !== undefined
      ? { admin_password: opts.adminPassword } : {};
    return this._request("POST",
      `/api/v1/webhooks/${checkRowId(id)}/rotate-secret`, { ...pickRequestOpts(opts), body });
  }

  /** Enqueue test delivery + one bounded attempt now. */
  async testWebhook(id, opts = {}) {
    const body = opts.adminPassword !== undefined
      ? { admin_password: opts.adminPassword } : {};
    return this._request("POST",
      `/api/v1/webhooks/${checkRowId(id)}/test`, { ...pickRequestOpts(opts), body });
  }

  // ---------------------------------------------------------- files

  async _uploadFile(file, { filename, maxUploadBytes, ...opts } = {}) {
    // Server contract (Task 35): RAW bytes body, filename in query —
    // not multipart. Extension must be in the server allowlist.
    // Audit10 L8: size cap (default 10 MiB, the server per-file
    // default; per-call maxUploadBytes overrides the client's)
    // checked against blob.size / byteLength BEFORE reading the
    // Blob into memory or sending anything.
    const cap = maxUploadBytes === undefined
      ? this._maxUploadBytes
      : checkCap(maxUploadBytes, "maxUploadBytes");
    const tooBig = () => new ValidationError(
      `File bahut badi hai (>${cap} bytes) / upload exceeds ` +
      `the ${cap}-byte cap (maxUploadBytes); server ka ` +
      "per-file default 10 MiB hai",
      { code: "upload_too_large" });
    let bytes, name = filename, contentType = "application/octet-stream";
    if (file && typeof file === "object" && "blob" in file) {
      if (file.blob.size > cap) throw tooBig();
      bytes = new Uint8Array(await file.blob.arrayBuffer());
      name = name ?? file.name;
      contentType = file.blob.type || contentType;
    } else if (typeof Blob !== "undefined" && file instanceof Blob) {
      if (file.size > cap) throw tooBig();
      bytes = new Uint8Array(await file.arrayBuffer());
      name = name ?? file.name;
      contentType = file.type || contentType;
    } else if (file instanceof Uint8Array) {
      if (file.byteLength > cap) throw tooBig();
      bytes = file;
    } else if (file instanceof ArrayBuffer) {
      if (file.byteLength > cap) throw tooBig();
      bytes = new Uint8Array(file);
    } else {
      throw new ValidationError(
        "File Blob/File, {blob,name}, Uint8Array ya ArrayBuffer ho / unsupported file input",
        { code: "invalid_file" });
    }
    // A Blob whose size lied still cannot slip past the cap.
    if (bytes.byteLength > cap) throw tooBig();
    const safeName = String(name ?? "").replace(/[\r\n"\\/]/g, "_").trim();
    const ext = (safeName.match(/\.[^.]+$/)?.[0] ?? "").toLowerCase();
    if (!ALLOWED_FILE_EXTS.has(ext)) {
      throw new ValidationError(
        `Filename extension ${ext || "(none)"} allowed nahi hai; chalega: ` +
        `${[...ALLOWED_FILE_EXTS].join(", ")} — filename: "note.txt" jaisa naam do`,
        { code: "invalid_file" });
    }
    const picked = pickRequestOpts(opts);
    const data = await this._request("POST", "/api/v1/files", {
      ...picked,
      rawBody: bytes, query: { filename: safeName },
      headers: { ...(picked.headers ?? {}),
                 "Content-Type": contentType },
    });
    return data?.file ?? data;
  }

  async _listFiles({ limit, offset, ...opts } = {}) {
    const page = checkPagination({ limit, offset });
    const data = await this._request("GET", "/api/v1/files",
      { ...pickRequestOpts(opts), query: page });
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
   * Buffer.from(await blob.arrayBuffer()). Held in memory under
   * the maxResponseBytes cap (default 16 MiB, Audit4 M6); past
   * it ProtocolError is thrown. No streaming-to-disk API here.
   */
  async _downloadFile(id, opts = {}) {
    const handle = await this._performFetch("GET",
      `/api/v1/files/${checkRowId(id)}`, pickRequestOpts(opts));
    const res = handle.res;
    if (!res.ok) throw await this._errorFromResponse(handle);
    const bytes = await handle.bytes();
    const blob = new Blob([bytes],
      { type: res.headers.get("content-type") ?? "" });
    return {
      blob,
      contentType: res.headers.get("content-type"),
      filename: filenameFromDisposition(res.headers.get("content-disposition")),
      size: blob.size,
    };
  }

  async _deleteFile(id, opts = {}) {
    return this._request("DELETE", `/api/v1/files/${checkRowId(id)}`, { ...pickRequestOpts(opts) });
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
   * hint honoured but clamped to 250..30000 ms, Audit4 M4),
   * timeoutMs (connect/headers only — the stream itself is
   * long-lived, M5; default the client timeoutMs),
   * maxSseEventBytes (one line/event cap, M6), onError, onOpen.
   * Auth/permission/protocol errors are never retried — they end
   * the subscription and reject `done`.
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
      timeoutMs = undefined, maxSseEventBytes = undefined,
    } = options;
    // Audit8 M5: NaN/Infinity/negative/fractional budgets behaved
    // as unbounded. A reconnect budget is a count: validate it.
    if (!Number.isInteger(maxReconnects) || maxReconnects < 0
        || maxReconnects > 10000) {
      throw new ValidationError(
        "maxReconnects 0 ya positive poora number ho / maxReconnects must be a non-negative integer",
        { code: "invalid_subscribe" });
    }
    if (typeof reconnect !== "boolean") {
      throw new ValidationError(
        "reconnect true/false ho / reconnect must be a boolean",
        { code: "invalid_subscribe" });
    }
    if (typeof reconnectDelayMs !== "number"
        || !Number.isFinite(reconnectDelayMs) || reconnectDelayMs < 0) {
      throw new ValidationError(
        "reconnectDelayMs 0 ya positive number ho / reconnectDelayMs must be a non-negative finite number",
        { code: "invalid_subscribe" });
    }
    const connectTimeoutMs = timeoutMs === undefined
      ? this._timeoutMs : checkTimeoutMs(timeoutMs);
    const sseCap = maxSseEventBytes === undefined
      ? this._maxSseEventBytes
      : checkCap(maxSseEventBytes, "maxSseEventBytes");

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
      let delay = Math.min(reconnectDelayMs, SSE_RETRY_MAX_MS);
      // Audit8 M5 + Audit9 M4: the budget resets only on a STABLE
      // connection (open at least this long) -- never merely
      // because headers were accepted or one event arrived, or an
      // accept/event-then-close server reconnects forever and
      // maxReconnects never fires.
      const stableMs = Math.max(5000, reconnectDelayMs);
      for (;;) {
        let handle = null;
        let openedAt = null;
        try {
          const headers = { Accept: "text/event-stream" };
          if (lastEventId !== null) headers["Last-Event-ID"] = lastEventId;
          handle = await this._performFetch("GET", "/api/v1/events",
            { query, headers, signal: controller.signal,
              timeoutMs: connectTimeoutMs });
          const res = handle.res;
          if (!res.ok) throw await this._errorFromResponse(handle);
          if (!res.body) {
            handle.finish();
            throw new ProtocolError("Realtime stream khali hai / empty realtime stream",
              { code: "empty_stream", status: res.status });
          }
          // Headers accepted: timeout stops here, stream is
          // long-lived; close()/outer signal still abort it (M5).
          handle.headersDone();
          openedAt = Date.now();
          onOpen?.();
          const parser = new SSEParser({ maxEventBytes: sseCap });
          const decoder = new TextDecoder();
          let firstChunk = true;
          for await (const chunk of res.body) {
            let text = typeof chunk === "string"
              ? chunk : decoder.decode(chunk, { stream: true });
            if (firstChunk) { text = text.replace(/^\uFEFF/, ""); firstChunk = false; }
            for (const ev of parser.push(text)) {
              if (ev.id !== null) lastEventId = ev.id;
              if (ev.retry !== null) delay = clampSseRetry(ev.retry);
              onEvent(ev);
            }
          }
          for (const ev of parser.end()) {
            if (ev.id !== null) lastEventId = ev.id;
            if (ev.retry !== null) delay = clampSseRetry(ev.retry);
            onEvent(ev);
          }
          if (closed || controller.signal.aborted) return;
          throw new NetworkError("Realtime connection band ho gaya / realtime stream ended",
            { code: "stream_ended" });
        } catch (err) {
          if (closed || controller.signal.aborted) return;
          const fatal = err instanceof AuthError || err instanceof PermissionError
            || err instanceof NotFoundError || err instanceof ValidationError
            || err instanceof ProtocolError
            || err?.code === "redirect_refused"; // Audit4 H1: dobara try nahi
          // Audit9 M4: an event alone does NOT reset the budget;
          // only a connection that stayed open >= stableMs does.
          if (openedAt !== null
              && Date.now() - openedAt >= stableMs) {
            attempt = 0;
            delay = Math.min(reconnectDelayMs, SSE_RETRY_MAX_MS);
          }
          if (fatal || !reconnect || attempt >= maxReconnects) throw err;
          attempt += 1;
          onError?.(err, attempt);
          await sleep(delay, controller.signal);
          delay = Math.min(delay * 2, SSE_RETRY_MAX_MS);
        } finally {
          handle?.finish();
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

  async _request(method, path,
                 { body, rawBody, query, headers, signal, timeoutMs,
                   maxResponseBytes } = {}) {
    const mutating = ["POST", "PATCH", "PUT", "DELETE"].includes(method)
      && path !== "/api/v1/auth/login"
      && path !== "/api/v1/auth/login/mfa" && path !== "/api/v1/setup";
    if (mutating) await this._ensureCsrf();
    const handle = await this._performFetch(method, path,
      { body, rawBody, query, headers, signal, timeoutMs, maxResponseBytes });
    const res = handle.res;
    // Body read stays under the timeout and the size cap (M5/M6).
    const text = await handle.text();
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
      if (payload.ok) {
        // Merge v65: MFA confirm/disable/regenerate rotate the
        // acting session (Audit18 auth L2) and return the fresh
        // csrf_token; adopt csrf/user from every ok envelope like
        // the Python/Dart/Go SDKs, or the next mutation sends the
        // dead session's CSRF and 403s. Token capture stays with
        // the explicit auth calls (_captureAuth).
        const data = payload.data;
        if (data && typeof data === "object") {
          if (typeof data.csrf_token === "string" && data.csrf_token) {
            this._csrfToken = data.csrf_token;
          }
          if (data.user && typeof data.user === "object") {
            this.user = data.user;
          }
        }
        return payload.data ?? null;
      }
      throw errorFromEnvelope(res.status, payload.error, res.headers);
    }
    if (!res.ok) throw errorFromEnvelope(res.status, null, res.headers);
    if (payload === null) return null; // e.g. 204 No Content
    throw new ProtocolError(
      "Server ka jawab envelope me nahi hai / response is missing the {ok,data} envelope",
      { code: "bad_envelope", status: res.status,
        requestId: res.headers.get("x-request-id") });
  }

  /**
   * Cookie jar (Audit4 M2). Only gb_session / __Host-gb_session are
   * stored, and only from 2xx responses (never 3xx or >=400).
   * Expires (past = delete) and Max-Age (<=0 = delete, wins over
   * Expires) are honoured; empty value deletes. __Host- is refused
   * unless https + Secure + Path=/ + no Domain. Path and Secure
   * are honoured when sending (see _cookieHeader).
   */
  _storeCookies(headers, status) {
    if (!(status >= 200 && status < 300)) return;
    const scheme = this._effectiveScheme();
    const host = this._baseHost
      ?? globalThis.location?.hostname ?? null;
    const now = Date.now();
    for (const raw of parseSetCookies(headers)) {
      const [first, ...attrParts] = String(raw).split(";");
      const eq = first.indexOf("=");
      if (eq === -1) continue;
      const name = first.slice(0, eq).trim();
      if (name !== SESSION_COOKIE && name !== HOST_SESSION_COOKIE) continue;
      let value = first.slice(eq + 1).trim();
      if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) {
        value = value.slice(1, -1);
      }
      const attrs = new Map();
      for (const part of attrParts) {
        const aeq = part.indexOf("=");
        const key = (aeq === -1 ? part : part.slice(0, aeq)).trim().toLowerCase();
        if (key && !attrs.has(key)) {
          attrs.set(key, aeq === -1 ? true : part.slice(aeq + 1).trim());
        }
      }
      let expiresAt = null;
      let deleteCookie = value === "";
      const maxAgeRaw = attrs.get("max-age");
      if (typeof maxAgeRaw === "string" && /^-?\d+$/.test(maxAgeRaw)) {
        const maxAge = Number(maxAgeRaw);
        if (maxAge <= 0) deleteCookie = true;
        else expiresAt = Math.min(now + maxAge * 1000, 8.64e15);
      } else if (typeof attrs.get("expires") === "string") {
        const when = Date.parse(attrs.get("expires"));
        if (!Number.isNaN(when)) {
          if (when <= now) deleteCookie = true;
          else expiresAt = when;
        }
      }
      if (deleteCookie) {
        this._cookies.delete(name);
        continue;
      }
      // Malformed values never enter the jar (injection guard).
      if (/[;\s\u0000-\u001f\u007f]/.test(value)) continue;
      const pathAttr = attrs.get("path");
      const path = typeof pathAttr === "string" && pathAttr.startsWith("/")
        ? pathAttr : "/";
      const secure = attrs.has("secure");
      let domain = null;
      const domainAttr = attrs.get("domain");
      if (typeof domainAttr === "string" && domainAttr) {
        domain = domainAttr.toLowerCase().replace(/^\./, "").replace(/\.$/, "");
        if (name === HOST_SESSION_COOKIE) continue; // __Host- forbids Domain
        if (host) {
          const h = String(host).toLowerCase().replace(/^\[/, "").replace(/\]$/, "");
          const ipLike = /^[\d.]+$/.test(h) || h.includes(":");
          if (ipLike ? h !== domain
                     : !(h === domain || h.endsWith(`.${domain}`))) {
            continue; // Domain does not cover this host: refuse
          }
        }
      }
      if (name === HOST_SESSION_COOKIE
          && (scheme !== "https" || !secure || path !== "/")) {
        continue; // __Host- over http / without Secure / Path!=/ : refuse
      }
      this._cookies.set(name, { value, path, secure, domain, expiresAt });
    }
  }

  /**
   * Cookie header for one request path, or null. At most one
   * session cookie is sent (canonical, Audit4 M2): on https only
   * __Host- when eligible, on http only the plain name. Secure
   * plain cookies go over https, plus http loopback (browser
   * secure-context behaviour); __Host- never goes over http.
   */
  _cookieHeader(requestPath) {
    this._pruneCookies();
    if (!this._cookies.size) return null;
    const scheme = this._effectiveScheme();
    const host = this._baseHost
      ?? globalThis.location?.hostname ?? null;
    const eligible = (name) => {
      const entry = this._cookies.get(name);
      if (!entry) return null;
      if (!cookiePathMatches(entry.path, requestPath)) return null;
      if (entry.domain && host) {
        const h = String(host).toLowerCase().replace(/^\[/, "").replace(/\]$/, "");
        if (!(h === entry.domain || h.endsWith(`.${entry.domain}`))) return null;
      }
      if (name === HOST_SESSION_COOKIE) {
        return scheme === "https" ? entry : null;
      }
      if (entry.secure && scheme !== "https"
          && !(scheme === "http" && host && isLoopbackHost(host))) {
        return null;
      }
      return entry;
    };
    if (scheme === "https") {
      const hostEntry = eligible(HOST_SESSION_COOKIE);
      if (hostEntry) return `${HOST_SESSION_COOKIE}=${hostEntry.value}`;
    }
    const plain = eligible(SESSION_COOKIE);
    return plain ? `${SESSION_COOKIE}=${plain.value}` : null;
  }

  async _errorFromResponse(handle) {
    // Error bodies are capped + timeout-bound like any body (M5/M6);
    // an over-cap error body surfaces as ProtocolError.
    const text = await handle.text();
    let payload = null;
    try { payload = JSON.parse(text); } catch { /* not JSON */ }
    return errorFromEnvelope(handle.res.status,
      payload?.error ?? null, handle.res.headers);
  }

  /**
   * One HTTP exchange. Returns a handle whose text()/bytes() read
   * the body under the SAME timeout that bounded connect/headers
   * (Audit4 M5) and under the response-size cap (M6). For SSE the
   * caller instead calls headersDone() once headers are accepted
   * (timeout stops; the stream is long-lived) and finish() when
   * the stream ends. Caller aborts pass through untouched;
   * our timeout becomes TimeoutError. A timeout does not prove a
   * write was not committed — check before retrying (no
   * idempotency key exists).
   */
  async _performFetch(method, path,
                      { body, rawBody, query, headers = {}, signal,
                        timeoutMs, maxResponseBytes } = {}) {
    // Audit13 L8: send the validated copy, not the caller's
    // object (a getter could otherwise swap in a bad value
    // between check and fetch).
    const checkedHeaders = checkExtraHeaders(headers, "opts");
    const url = this.baseUrl + path + buildQuery(query);
    const finalHeaders = { Accept: "application/json", ...this._extraHeaders, ...checkedHeaders };
    const cookie = this._cookieHeader(path);
    if (cookie && !hasHeader(finalHeaders, "cookie")) {
      finalHeaders.Cookie = cookie;
    }
    // Task 41 merge: server accepts keys ONLY as Authorization: Bearer
    // and ONLY on the explicit table routes in isApiKeyRoute (Audit4
    // L2; else 403 api_key_not_allowed_here).
    if (this._apiKey && isApiKeyRoute(path)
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

    const limit = checkTimeoutMs(timeoutMs ?? this._timeoutMs);
    const defaultCap = maxResponseBytes === undefined
      ? this._maxResponseBytes
      : checkCap(maxResponseBytes, "maxResponseBytes");
    const controller = new AbortController();
    let timedOut = false;
    let timer = null;
    const onAbort = () => controller.abort(signal?.reason);
    if (signal) {
      if (signal.aborted) controller.abort(signal.reason);
      else signal.addEventListener("abort", onAbort, { once: true });
    }
    if (limit > 0) {
      timer = setTimeout(() => { timedOut = true; controller.abort(); }, limit);
    }
    const abortPromise = new Promise((_, reject) => {
      if (controller.signal.aborted) reject(controller.signal.reason);
      else controller.signal.addEventListener(
        "abort", () => reject(controller.signal.reason), { once: true });
    });
    abortPromise.catch(() => {}); // race() still observes the rejection
    const race = (promise) => Promise.race([promise, abortPromise]);
    const mapError = (err) => {
      if (timedOut) {
        return new TimeoutError(
          `Server ne ${limit}ms me jawab nahi diya / request timed out after ${limit}ms`,
          { code: "timeout", cause: err });
      }
      if (signal?.aborted) return err; // caller's own abort: untouched
      if (err?.name === "AbortError") return err;
      if (err instanceof GharBaseError) return err;
      return new NetworkError(
        "Server se sampark nahi ho paya / could not reach the GharBase server",
        { code: "network_error", cause: err });
    };
    let finished = false;
    const finish = () => {
      if (finished) return;
      finished = true;
      if (timer) clearTimeout(timer);
      timer = null;
      signal?.removeEventListener?.("abort", onAbort);
    };
    const headersDone = () => {
      if (timer) clearTimeout(timer);
      timer = null;
    };

    let res;
    try {
      res = await race(this._fetch(url, {
        method,
        headers: finalHeaders,
        body: payload,
        credentials: this._credentials,
        // Audit4 H1: kabhi redirect follow mat karo — 307/308 body
        // (login password samet) aur cookie/CSRF dusre origin ko
        // bhej deta hai. Server API ka koi sahi redirect nahi hai.
        redirect: "manual",
        signal: controller.signal,
      }));
    } catch (err) {
      finish();
      throw mapError(err);
    }
    if (res.type === "opaqueredirect"
        || (res.status >= 300 && res.status < 400)) {
      // 3xx cookies kabhi store nahi (H1+M2): _storeCookies se pehle roko.
      try { await res.body?.cancel(); } catch { /* ignore */ }
      finish();
      throw new ProtocolError(
        "Server ne redirect bheja; suraksha ke liye roka gaya / "
        + "server sent a redirect; refused for safety",
        { code: "redirect_refused", status: res.status,
          requestId: res.headers?.get?.("x-request-id") });
    }
    this._storeCookies(res.headers, res.status);

    const tooLarge = (cap) => new ProtocolError(
      `Server ka jawab bahut bada hai (>${cap} bytes) / response body ` +
      `exceeds the ${cap}-byte cap (maxResponseBytes)`,
      { code: "response_too_large", status: res.status,
        requestId: res.headers?.get?.("x-request-id") ?? null });

    const readBytes = async (capOverride) => {
      const cap = capOverride === undefined
        ? defaultCap : checkCap(capOverride, "maxResponseBytes");
      try {
        const declared = Number.parseInt(
          res.headers?.get?.("content-length"), 10);
        if (Number.isInteger(declared) && declared > cap) {
          try { await res.body?.cancel?.(); } catch { /* best effort */ }
          throw tooLarge(cap);
        }
        const chunks = [];
        let total = 0;
        const take = (chunk) => {
          const bytes = chunk instanceof Uint8Array ? chunk
            : typeof chunk === "string" ? new TextEncoder().encode(chunk)
            : chunk instanceof ArrayBuffer ? new Uint8Array(chunk)
            : ArrayBuffer.isView(chunk)
              ? new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength)
              : new Uint8Array(chunk ?? []);
          total += bytes.byteLength;
          if (total > cap) throw tooLarge(cap);
          chunks.push(bytes);
        };
        if (res.body && typeof res.body.getReader === "function") {
          const reader = res.body.getReader();
          try {
            for (;;) {
              const { done, value } = await race(reader.read());
              if (done) break;
              if (value !== undefined) take(value);
            }
          } catch (err) {
            try { await reader.cancel(); } catch { /* best effort */ }
            throw err;
          } finally {
            try { reader.releaseLock(); } catch { /* already released */ }
          }
        } else if (res.body && typeof res.body[Symbol.asyncIterator] === "function") {
          const iterator = res.body[Symbol.asyncIterator]();
          for (;;) {
            const { done, value } = await race(iterator.next());
            if (done) break;
            if (value !== undefined) take(value);
          }
        } else if (typeof res.arrayBuffer === "function") {
          take(await race(res.arrayBuffer()));
        } else if (typeof res.text === "function") {
          take(await race(res.text()));
        } else if (typeof res.blob === "function") {
          take(await race((await race(res.blob())).arrayBuffer()));
        }
        const out = new Uint8Array(total);
        let offset = 0;
        for (const chunk of chunks) {
          out.set(chunk, offset);
          offset += chunk.byteLength;
        }
        return out;
      } catch (err) {
        throw mapError(err);
      } finally {
        finish();
      }
    };

    return {
      res,
      status: res.status,
      ok: res.ok,
      headers: res.headers,
      bytes: readBytes,
      async text(capOverride) {
        return new TextDecoder().decode(await readBytes(capOverride));
      },
      headersDone,
      finish,
      mapError,
      race,
    };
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
    let decoded = star[1].trim();
    try { decoded = decodeURIComponent(decoded); } catch { /* keep raw */ }
    return sanitizeFilename(decoded);
  }
  const plain = /filename\s*=\s*"?([^";]+)"?/i.exec(value);
  return plain ? sanitizeFilename(plain[1]) : null;
}

// Audit4 L8: server filenames are untrusted. Return a bare basename
// (no directories/traversal, no control chars) so apps joining it
// to a folder cannot be escaped. Null when nothing safe remains.
function sanitizeFilename(name) {
  const cleaned = String(name ?? "")
    .replace(/[\u0000-\u001f\u007f]/g, "");
  const parts = cleaned.split(/[\\/]+/).filter((part) => part.trim());
  let base = (parts.at(-1) ?? "").trim().replace(/[. ]+$/, "");
  if (!base || base === "." || base === "..") return null;
  return base;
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
