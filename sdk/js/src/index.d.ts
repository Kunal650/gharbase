// GharBase JavaScript SDK type declarations (Task 19; live-contract
// update Wave 5 Task 35). MIT.
export class GharBaseError extends Error {
  code: string;
  status: number;
  messageHi: string | null;
  messageHinglish: string | null;
  messageEn: string | null;
  /** Always null for server errors: server `details` are dropped
   *  (Audit4 L4). Server messages are untrusted text. */
  details: unknown;
  requestId: string | null;
  /** Safe serialisation: no challenge token, no server details. */
  toJSON(): Record<string, unknown>;
}
export class ValidationError extends GharBaseError {}
export class AuthError extends GharBaseError {}
/** Password accepted, session NOT minted yet (Task 92/102).
 *  Finish with completeMfaLogin(challengeToken, code).
 *  Treat challengeToken like a password — never log it. It is
 *  non-enumerable and redacted in toJSON() (Audit4 L3). */
export class MfaRequiredError extends AuthError {
  challengeToken: string | null;
  /** Epoch seconds when the challenge dies. */
  expiresAt: number | null;
}
export interface MfaChallenge {
  challengeToken: string;
  expiresAt: number | null;
  messageHi: string | null;
  messageHinglish: string | null;
}
export interface LoginOptions extends RequestOptions {
  /** TOTP/recovery code, used only if the server asks for MFA. */
  mfaCode?: string | number;
  /** (Async) callable returning the code; null/"" re-throws
   *  MfaRequiredError with the same challenge. */
  mfaCodeProvider?: (challenge: MfaChallenge) =>
    string | number | null | undefined |
    Promise<string | number | null | undefined>;
}
export class PermissionError extends GharBaseError {}
export class NotFoundError extends GharBaseError {}
export class ConflictError extends GharBaseError {}
export class PayloadTooLargeError extends GharBaseError {}
export class RateLimitError extends GharBaseError {
  retryAfterSeconds: number | null;
}
export class ServerError extends GharBaseError {}
export class NetworkError extends GharBaseError {}
export class TimeoutError extends NetworkError {}
export class ProtocolError extends GharBaseError {}

export type FilterOperator =
  | "eq" | "ne" | "gt" | "gte" | "lt" | "lte" | "contains" | "search"
  | "search_hi" | "in" | "is_null";
export type Filters =
  | Array<[string, FilterOperator, unknown] | { column: string; operator: FilterOperator; value: unknown }>
  | Record<string, unknown>;

export interface RequestOptions {
  signal?: AbortSignal;
  /** Bounds connect + headers + whole body (SSE: connect/headers
   *  only). 0 = none. Timeout != not-committed: check before
   *  retrying writes; there is no idempotency key. */
  timeoutMs?: number;
  /** Cap for this response body in bytes (default 16 MiB). */
  maxResponseBytes?: number;
  /** Extra headers. Authorization/Cookie/X-CSRF-Token are refused
   *  (Audit4 L6); other opts keys (body/query/...) are ignored. */
  headers?: Record<string, string>;
}
export declare const DEFAULT_MAX_RESPONSE_BYTES: number;
export declare const DEFAULT_MAX_SSE_EVENT_BYTES: number;
/** Default upload cap (10 MiB, Audit10 L8), checked before reading. */
export declare const DEFAULT_MAX_UPLOAD_BYTES: number;
/** Default listAll page bound (10,000, Audit10 L7). */
export declare const DEFAULT_MAX_PAGES: number;
export declare const SSE_RETRY_MIN_MS: number;
export declare const SSE_RETRY_MAX_MS: number;
export declare function clampSseRetry(ms: number): number;
export interface ListOptions extends RequestOptions {
  filters?: Filters;
  sort?: string;
  limit?: number;
  offset?: number;
  cursor?: string;
}
export interface Page<T = Record<string, unknown>> {
  rows: T[];
  limit: number;
  offset: number;
  total: number;
  next_cursor: string | null;
}
export interface SSEEvent {
  id: string | null;
  event: string;
  data: unknown;
  retry: number | null;
}
export interface Subscription {
  close(): void;
  readonly closed: boolean;
  readonly lastEventId: string | null;
  done: Promise<void>;
}
export interface ReferenceOptions {
  options: Array<{ id: number; label: string }>;
  total: number;
  truncated: boolean;
  [key: string]: unknown;
}
export interface CsvImportPlan {
  total_rows: number;
  valid_count: number;
  error_count: number;
  errors: unknown[];
  warnings: unknown[];
  imported?: number;
  imported_ids?: number[];
  file_id: string;
  [key: string]: unknown;
}
export interface CsvExport {
  blob: Blob;
  text: string;
  filename: string;
  exportedRows: number | null;
  totalRows: number | null;
  truncated: boolean;
}
export interface WebhookConfig {
  events?: string[];
  tables?: string[];
  fields?: string[];
  /** Audit8 M1 step-up: required to create a webhook. */
  adminPassword?: string;
}
export interface TableClient {
  name: string;
  list<T = Record<string, unknown>>(opts?: ListOptions): Promise<Page<T>>;
  listAll<T = Record<string, unknown>>(
    opts?: ListOptions & { pageSize?: number;
      /** Page bound (default 10,000); null = explicit unbounded
       * opt-out (Audit10 L7). */
      maxPages?: number | null }): AsyncGenerator<T>;
  get<T = Record<string, unknown>>(id: string | number, opts?: RequestOptions): Promise<T>;
  create<T = Record<string, unknown>>(row: Record<string, unknown>, opts?: RequestOptions): Promise<T>;
  update<T = Record<string, unknown>>(
    id: string | number, patch: Record<string, unknown>, opts?: RequestOptions): Promise<T>;
  delete(id: string | number, opts?: RequestOptions): Promise<unknown>;
  referenceOptions(column: string,
    opts?: RequestOptions & { query?: string; limit?: number; selected?: number }):
    Promise<ReferenceOptions>;
  searchHi(column: string, term: string, opts?: ListOptions): Promise<Page>;
  previewCsvImport(fileId: string,
    opts?: RequestOptions & { mapping?: Record<string, string | null> }):
    Promise<CsvImportPlan>;
  importCsv(fileId: string,
    opts?: RequestOptions & { mapping?: Record<string, string | null>;
      mode?: "all_or_nothing" | "skip_errors" }): Promise<CsvImportPlan>;
  importCsvFile(
    source: Blob | { blob: Blob; name?: string } | Uint8Array | ArrayBuffer,
    opts?: RequestOptions & { filename?: string;
      mapping?: Record<string, string | null>;
      mode?: "all_or_nothing" | "skip_errors"; previewOnly?: boolean;
      maxUploadBytes?: number }):
    Promise<CsvImportPlan>;
  exportCsv(opts?: RequestOptions): Promise<CsvExport>;
}

export class SSEParser {
  constructor(options?: { maxEventBytes?: number });
  push(chunk: string): SSEEvent[];
  end(): SSEEvent[];
}
export function parseSSE(
  text: string, options?: { maxEventBytes?: number }): SSEEvent[];
export function encodeFilters(filters?: Filters | null): string[];

export interface GharBaseOptions {
  /** "" = same origin, else an http(s) origin: no userinfo/query/
   *  fragment/path; plain http is loopback-only. */
  baseUrl?: string;
  /** Session token to resume (sent as gb_session cookie).
   *  Must not contain ";" or whitespace. */
  token?: string | null;
  /** Sent as Authorization: Bearer only on explicit table routes:
   *  list/create tables, describe, permissions, rows (incl.
   *  search_hi), reference-options, CSV import/preview, export.
   *  Server enforces scopes (admin routes need admin scope);
   *  never sent to auth/health/files/events/webhooks (Audit4 L2). */
   *  Cleared by logout() and MFA-required login; setApiKey()
   *  re-enables it. */
  apiKey?: string | null;
  fetch?: typeof fetch;
  credentials?: RequestCredentials;
  timeoutMs?: number;
  /** Cap for one buffered response body (default 16 MiB). */
  maxResponseBytes?: number;
  /** Cap for one buffered SSE line/event (default 1 MiB). */
  maxSseEventBytes?: number;
  /** Cap for one upload body (default 10 MiB, Audit10 L8),
   * checked before reading/sending. */
  maxUploadBytes?: number;
  /** Extra headers on every request; Authorization/Cookie/
   *  X-CSRF-Token are refused (Audit4 L6). */
  headers?: Record<string, string>;
}

export class GharBaseClient {
  constructor(options?: GharBaseOptions);
  baseUrl: string;
  user: Record<string, unknown> | null;
  readonly token: string | null;
  /** Throws ValidationError on `;`/whitespace/control in token. */
  setToken(token: string | null): void;
  /** Set/replace the API key; null/"" clears it. */
  setApiKey(apiKey: string | null): void;
  /** Drop the API key (also done by logout()/MFA-required login). */
  clearApiKey(): void;
  readonly hasApiKey: boolean;
  health(opts?: RequestOptions): Promise<Record<string, unknown>>;
  setupStatus(opts?: RequestOptions): Promise<{ needs_setup: boolean }>;
  setup(email: string, password: string, setupToken: string,
        opts?: RequestOptions): Promise<Record<string, unknown> | null>;
  login(email: string, password: string, opts?: LoginOptions): Promise<unknown>;
  completeMfaLogin(challengeToken: string, code: string | number,
                   opts?: RequestOptions): Promise<unknown>;
  loginMfa(challengeToken: string, code: string | number,
           opts?: RequestOptions): Promise<unknown>;
  logout(opts?: RequestOptions): Promise<unknown>;
  me(opts?: RequestOptions): Promise<Record<string, unknown> | null>;
  auth: {
    setup: GharBaseClient["setup"];
    setupStatus: GharBaseClient["setupStatus"];
    login: GharBaseClient["login"];
    completeMfaLogin: GharBaseClient["completeMfaLogin"];
    loginMfa: GharBaseClient["loginMfa"];
    logout: GharBaseClient["logout"];
    me: GharBaseClient["me"];
  };
  listTables(opts?: RequestOptions): Promise<string[]>;
  createTable(name: string, columns: Array<Record<string, unknown>>,
              opts?: RequestOptions): Promise<Record<string, unknown>>;
  describeTable(name: string,
                opts?: RequestOptions): Promise<Record<string, unknown>>;
  setTablePermissions(
    name: string,
    perms: { readRule?: string; writeRule?: string; ownerOnly?: boolean;
             adminPassword?: string },
    opts?: RequestOptions): Promise<Record<string, unknown>>;
  tables: {
    list: GharBaseClient["listTables"];
    create: GharBaseClient["createTable"];
    describe: GharBaseClient["describeTable"];
    setPermissions: GharBaseClient["setTablePermissions"];
  };
  table(name: string): TableClient;
  files: {
    upload(
      file: Blob | { blob: Blob; name?: string } | Uint8Array | ArrayBuffer,
      opts?: RequestOptions & { filename?: string;
        /** Per-call upload cap override (default: client
         * maxUploadBytes, itself defaulting to 10 MiB). */
        maxUploadBytes?: number },
    ): Promise<unknown>;
    list(opts?: { limit?: number; offset?: number } & RequestOptions): Promise<unknown>;
    download(id: string | number, opts?: RequestOptions): Promise<{
      blob: Blob; contentType: string | null; filename: string | null; size: number;
    }>;
    delete(id: string | number, opts?: RequestOptions): Promise<unknown>;
  };
  subscribe(
    target: string | { table: string },
    onEvent: (event: SSEEvent) => void,
    options?: {
      reconnect?: boolean;
      maxReconnects?: number;
      /** Server retry: hints are clamped to 250..30000 ms. */
      reconnectDelayMs?: number;
      /** Connect/headers timeout only; stream is long-lived. */
      timeoutMs?: number;
      maxSseEventBytes?: number;
      onError?: (error: Error, attempt: number) => void;
      onOpen?: () => void;
      signal?: AbortSignal;
    },
  ): Subscription;
  realtime: { subscribe: GharBaseClient["subscribe"] };
  referenceOptions(table: string, column: string,
    opts?: RequestOptions & { query?: string; limit?: number; selected?: number }):
    Promise<ReferenceOptions>;
  searchHi(table: string, column: string, term: string,
           opts?: ListOptions): Promise<Page>;
  previewCsvImport(table: string, fileId: string,
    opts?: RequestOptions & { mapping?: Record<string, string | null> }):
    Promise<CsvImportPlan>;
  importCsv(table: string, fileId: string,
    opts?: RequestOptions & { mapping?: Record<string, string | null>;
      mode?: "all_or_nothing" | "skip_errors" }): Promise<CsvImportPlan>;
  importCsvFile(table: string,
    source: Blob | { blob: Blob; name?: string } | Uint8Array | ArrayBuffer,
    opts?: RequestOptions & { filename?: string;
      mapping?: Record<string, string | null>;
      mode?: "all_or_nothing" | "skip_errors"; previewOnly?: boolean;
      maxUploadBytes?: number }):
    Promise<CsvImportPlan>;
  exportCsv(table: string, opts?: RequestOptions): Promise<CsvExport>;
  /** Admin session only; signing_secret shown exactly once. */
  listWebhooks(opts?: RequestOptions): Promise<unknown>;
  createWebhook(name: string, url: string, cfg?: WebhookConfig,
                opts?: RequestOptions): Promise<unknown>;
  getWebhook(id: string, opts?: RequestOptions): Promise<unknown>;
  updateWebhook(id: string,
    changes: Partial<WebhookConfig> & { name?: string; url?: string;
             enabled?: boolean; admin_password?: string },
    opts?: RequestOptions): Promise<unknown>;
  /** Audit9 L6 step-up: opts.adminPassword required. */
  deleteWebhook(id: string,
    opts?: RequestOptions & { adminPassword?: string }): Promise<unknown>;
  rotateWebhookSecret(id: string,
    opts?: RequestOptions & { adminPassword?: string }): Promise<unknown>;
  testWebhook(id: string,
    opts?: RequestOptions & { adminPassword?: string }): Promise<unknown>;
  webhooks: {
    list: GharBaseClient["listWebhooks"];
    create: GharBaseClient["createWebhook"];
    get: GharBaseClient["getWebhook"];
    update: GharBaseClient["updateWebhook"];
    delete: GharBaseClient["deleteWebhook"];
    rotateSecret: GharBaseClient["rotateWebhookSecret"];
    test: GharBaseClient["testWebhook"];
  };
}
export default GharBaseClient;
