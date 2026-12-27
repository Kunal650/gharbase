<?php
declare(strict_types=1);

namespace GharBase;

/**
 * GharBase PHP SDK — PHP standard library only, zero Composer
 * dependencies. HTTP PHP ke built-in stream wrapper se jata hai
 * (ext-curl zaroori nahi); JSON ke liye ext-json (PHP 8 mein
 * hamesha bundled) chahiye. MIT licence.
 *
 * Wave 21 Task 165 of "10,000 Agents, Ek Cloud". Server contract
 * Python/JS/Dart SDKs wala hi hai (cookie session + CSRF token har
 * mutation par, raw-body file upload, /api/v1/events SSE,
 * column:op:JSON-value filters, search_hi Hindi khoj).
 *
 * Seema imaandaari se: ye SDK is machine par compile/run prove
 * NAHI hua kyunki yahan PHP maujood nahi hai. conformance_check.py
 * static API surface + exact request shapes ko canonical server
 * par live prove karta hai; PHP wali machine par pehla kadam
 * `php tests/gharbase_test.php` hai. README mein bhi likha hai.
 *
 *     require __DIR__ . '/sdk/php/src/GharBaseClient.php';
 *     // ya Composer autoload (composer.json saath hai)
 *
 *     $gb = new GharBase\GharBaseClient('http://127.0.0.1:8765');
 *     $gb->login('ram@example.com', 'mera-lamba-password');
 *     $page = $gb->listRows('grahak', [
 *         'filters' => [new GharBase\GharFilter('balance', 'gte', 100)],
 *         'sort' => '-balance', 'limit' => 50,
 *     ]);
 *     foreach ($page['rows'] as $row) { echo $row['name'], "\n"; }
 */

require_once __DIR__ . '/Errors.php';

/** Ek filter: column + operator + typed value. */
class GharFilter
{
    public string $column;
    public string $op;
    /** @var mixed */
    public $value;

    /** @param mixed $value */
    public function __construct(string $column, string $op, $value)
    {
        $this->column = $column;
        $this->op = $op;
        $this->value = $value;
    }

    /** Wire shape: column:op:<JSON value> (Task 35 server format). */
    public function encode(): string
    {
        $json = json_encode(
            $this->value,
            JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
        );
        return $this->column . ':' . $this->op . ':' . ($json === false ? 'null' : $json);
    }
}

/** Ek Server-Sent Event. $data parsed JSON hota hai jab mumkin ho. */
class GharBaseEvent
{
    public string $event = 'message';
    /** @var mixed */
    public $data = null;
    public ?string $id = null;
    public ?int $retry = null;
}

/**
 * Ek GharBase server ka client (single origin).
 *
 * Auth cookie + CSRF based hai: setup()/login() session cookie aur
 * response ka csrf_token store karte hain; har mutating request
 * X-CSRF-Token bhejta hai. logout() dono saaf karta hai.
 *
 * MFA accounts (Task 92): login() MfaRequiredError phenkta hai
 * jismein challengeToken hota hai (session abhi bana hi nahi) —
 * ya 'mfa_code' / 'mfa_code_provider' option dusra kadam usi call
 * mein poora karta hai; completeMfaLogin() haath se poora karta
 * hai. Koi bypass nahi.
 *
 * Options (constructor teesra argument):
 *   timeout        float seconds (default 15)
 *   session_token  existing session resume (CSRF pehli mutation
 *                  se pehle /auth/me se aa jayega)
 *   session_cookie cookie naam (default 'gb_session')
 *   api_key        sirf table routes par Authorization: Bearer
 *                  (Task 33 contract; baaki routes 403 dete hain)
 *   language       Accept-Language (default 'hi')
 */
class GharBaseClient
{
    public const VERSION = '0.1.0';

    private const TABLE_RE = '/^[a-z][a-z0-9_]{0,62}$/';
    private const FILTER_OPS = [
        'eq', 'ne', 'gt', 'gte', 'lt', 'lte', 'contains', 'search',
        'search_hi', 'in', 'is_null',
    ];
    private const MAX_LIMIT = 100; // Task 12 hard clamp
    // Server extension allowlist (storage.py); client par bhi check
    // taaki error bytes bhejne se pehle saaf mile.
    private const ALLOWED_EXTS = [
        'png', 'jpg', 'jpeg', 'gif', 'webp', 'pdf', 'txt', 'csv',
        'md', 'zip', 'docx', 'xlsx',
    ];

    private string $baseUrl;
    private float $timeout;
    private string $sessionCookie;
    private ?string $apiKey;
    private string $language;
    /** @var array<string,string> */
    private array $cookies = [];
    private ?string $csrfToken = null;
    /** @var array<string,mixed>|null */
    public ?array $user = null;

    /** @param array<string,mixed> $options */
    public function __construct(string $baseUrl, array $options = [])
    {
        $parts = parse_url($baseUrl);
        if ($parts === false
            || !isset($parts['scheme'], $parts['host'])
            || !in_array($parts['scheme'], ['http', 'https'], true)
        ) {
            throw new ValidationError(
                "base_url http(s)://host[:port] hona chahiye, mila: $baseUrl"
            );
        }
        $this->baseUrl = rtrim($baseUrl, '/');
        $this->timeout = isset($options['timeout'])
            ? (float) $options['timeout'] : 15.0;
        $this->sessionCookie = isset($options['session_cookie'])
            ? (string) $options['session_cookie'] : 'gb_session';
        $this->apiKey = isset($options['api_key'])
            ? (string) $options['api_key'] : null;
        $this->language = isset($options['language'])
            ? (string) $options['language'] : 'hi';
        if (!empty($options['session_token'])) {
            $this->cookies[$this->sessionCookie] =
                (string) $options['session_token'];
        }
    }

    // ------------------------------------------------------------ plumbing

    private static function checkTable(string $table): string
    {
        if (preg_match(self::TABLE_RE, $table) !== 1) {
            throw new ValidationError(
                "Invalid table name '$table': ^[a-z][a-z0-9_]{0,62}\$ se mile"
            );
        }
        return $table;
    }

    /** @param mixed $value */
    private static function checkId($value, string $what = 'id'): string
    {
        $text = trim((string) $value);
        if ($text === '' || strpos($text, '/') !== false
            || strpos($text, '\\') !== false
            || $text === '.' || $text === '..'
        ) {
            throw new ValidationError("Invalid $what: $text");
        }
        return rawurlencode($text);
    }

    private static function checkPagination(?int $limit, int $offset): void
    {
        if ($limit !== null && ($limit < 1 || $limit > self::MAX_LIMIT)) {
            throw new ValidationError(
                'limit 1..' . self::MAX_LIMIT . " ka int ho, mila: $limit"
            );
        }
        if ($offset < 0) {
            throw new ValidationError(
                "offset non-negative int ho, mila: $offset"
            );
        }
    }

    /**
     * @param array<string,string> $extra
     * @return array<int,string> "Name: value" lines
     */
    private function headerLines(array $extra = [], string $path = ''): array
    {
        $headers = [
            'Accept' => 'application/json',
            'Accept-Language' => $this->language,
            'User-Agent' => 'GharBase-PHP-SDK/' . self::VERSION,
        ];
        if ($this->cookies !== []) {
            $pairs = [];
            foreach ($this->cookies as $k => $v) {
                $pairs[] = $k . '=' . $v;
            }
            $headers['Cookie'] = implode('; ', $pairs);
        }
        // Task 33: key sirf Authorization: Bearer aur sirf table
        // routes par; kahin aur bhejne par 403 api_key_not_allowed_here.
        if ($this->apiKey !== null
            && strpos($path, '/api/v1/tables') === 0
        ) {
            $headers['Authorization'] = 'Bearer ' . $this->apiKey;
        }
        if ($this->csrfToken !== null) {
            $headers['X-CSRF-Token'] = $this->csrfToken;
        }
        foreach ($extra as $k => $v) {
            $headers[$k] = $v;
        }
        $lines = [];
        foreach ($headers as $k => $v) {
            $lines[] = $k . ': ' . $v;
        }
        return $lines;
    }

    /** @param array<int,string> $responseHeaders raw header lines */
    private function storeCookies(array $responseHeaders): void
    {
        foreach ($responseHeaders as $line) {
            if (stripos($line, 'Set-Cookie:') !== 0) {
                continue;
            }
            $raw = trim(substr($line, strlen('Set-Cookie:')));
            $semi = strpos($raw, ';');
            $first = $semi === false ? $raw : substr($raw, 0, $semi);
            $attrs = $semi === false ? '' : substr($raw, $semi);
            $eq = strpos($first, '=');
            if ($eq === false) {
                continue;
            }
            $name = trim(substr($first, 0, $eq));
            $value = trim(substr($first, $eq + 1));
            if ($name === '') {
                continue;
            }
            $expired = $value === ''
                || strpos(str_replace(' ', '', strtolower($attrs)), 'max-age=0') !== false;
            if ($expired) {
                unset($this->cookies[$name]);
            } else {
                $this->cookies[$name] = $value;
            }
        }
    }

    /**
     * Ek HTTP request stream wrapper se.
     *
     * @param array<int,string> $headerLines
     * @return array{0:int,1:string,2:array<int,string>}
     *         [status, body, response header lines]
     */
    private function rawRequest(
        string $method,
        string $url,
        array $headerLines,
        ?string $body,
        ?float $timeout = null
    ): array {
        $context = stream_context_create([
            'http' => [
                'method' => $method,
                'header' => implode("\r\n", $headerLines),
                'content' => $body ?? '',
                'ignore_errors' => true,
                'follow_location' => 1,
                'max_redirects' => 5,
                'timeout' => $timeout ?? $this->timeout,
            ],
            'ssl' => [
                // Certificate verification band NAHI karte — kabhi nahi.
                'verify_peer' => true,
                'verify_peer_name' => true,
            ],
        ]);
        // $http_response_header PHP is scope mein bhar deta hai.
        $http_response_header = [];
        $result = @file_get_contents($url, false, $context);
        if ($result === false && $http_response_header === []) {
            $err = error_get_last();
            throw new NetworkError(
                'GharBase server tak nahi pahunch paye / cannot reach '
                . $this->baseUrl . ': '
                . (isset($err['message']) ? $err['message'] : 'network error')
            );
        }
        $status = 0;
        foreach ($http_response_header as $line) {
            if (preg_match('#^HTTP/\S+ (\d{3})#', $line, $m) === 1) {
                $status = (int) $m[1]; // redirect ke baad aakhri status
            }
        }
        $this->storeCookies($http_response_header);
        return [$status, $result === false ? '' : $result, $http_response_header];
    }

    /** @param array<int,string> $responseHeaders */
    private static function retryAfter(array $responseHeaders): ?int
    {
        foreach ($responseHeaders as $line) {
            if (stripos($line, 'Retry-After:') === 0) {
                $raw = trim(substr($line, strlen('Retry-After:')));
                return is_numeric($raw) ? (int) $raw : null;
            }
        }
        return null;
    }

    /** @param mixed $data */
    private function captureAuth($data): void
    {
        if (is_array($data)) {
            if (!empty($data['csrf_token']) && is_string($data['csrf_token'])) {
                $this->csrfToken = $data['csrf_token'];
            }
            if (isset($data['user']) && is_array($data['user'])) {
                $this->user = $data['user'];
            }
        }
    }

    private function ensureCsrf(): void
    {
        // Mutation ko X-CSRF-Token chahiye. session_token resume ke
        // baad woh na ho to /auth/me se aa jata hai. Logged-out par
        // no-op (server 401 dega).
        if ($this->csrfToken !== null || $this->cookies === []) {
            return;
        }
        try {
            $this->me();
        } catch (GharBaseError $ignored) {
            // Asli request asli error dikhayegi.
        }
    }

    /**
     * @param mixed $body JSON-encodable ya null
     * @param array<int,array{0:string,1:string}>|null $params
     * @return mixed envelope ka data
     */
    private function requestJson(
        string $method,
        string $path,
        $body = null,
        ?array $params = null,
        ?bool $mutating = null
    ) {
        if ($mutating === null) {
            $mutating = in_array($method, ['POST', 'PATCH', 'PUT', 'DELETE'], true)
                && !in_array($path, [
                    '/api/v1/auth/login',
                    '/api/v1/auth/login/mfa',
                    '/api/v1/setup',
                ], true);
        }
        if ($mutating) {
            $this->ensureCsrf();
        }
        $url = $this->baseUrl . $path;
        if ($params !== null && $params !== []) {
            $pairs = [];
            foreach ($params as $pair) {
                $pairs[] = rawurlencode($pair[0]) . '=' . rawurlencode($pair[1]);
            }
            $url .= '?' . implode('&', $pairs);
        }
        $extra = [];
        $content = null;
        if ($body !== null) {
            $content = json_encode(
                $body,
                JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
            );
            if ($content === false) {
                throw new ValidationError('Body JSON mein nahi badla');
            }
            $extra['Content-Type'] = 'application/json; charset=utf-8';
        }
        [$status, $raw, $respHeaders] = $this->rawRequest(
            $method,
            $url,
            $this->headerLines($extra, $path),
            $content
        );
        if ($raw === '') {
            if ($status >= 200 && $status < 300) {
                return null;
            }
            throw errorFromEnvelope($status, [], self::retryAfter($respHeaders));
        }
        $payload = json_decode($raw, true);
        if (!is_array($payload) || !array_key_exists('ok', $payload)) {
            if ($status >= 400) {
                throw errorFromEnvelope($status, [], self::retryAfter($respHeaders));
            }
            throw new ProtocolError(
                "Server ne JSON envelope nahi bheja (HTTP $status)",
                null,
                $status
            );
        }
        if ($payload['ok'] === true) {
            if ($status >= 400) {
                throw new ProtocolError(
                    "Envelope ok=true lekin HTTP $status",
                    null,
                    $status
                );
            }
            $data = $payload['data'] ?? null;
            $this->captureAuth($data);
            return $data;
        }
        throw errorFromEnvelope(
            $status,
            $payload['error'] ?? null,
            self::retryAfter($respHeaders)
        );
    }

    /** @param mixed $data @return mixed */
    private static function unwrap($data, string $key)
    {
        if (is_array($data) && isset($data[$key])) {
            return $data[$key];
        }
        return $data;
    }

    // ------------------------------------------------------------ auth

    /** Public health: bare liveness {status, service}. */
    public function health(): array
    {
        return $this->requestJson('GET', '/api/v1/health');
    }

    /** {"needs_setup": bool} — pehla admin bana hai ya nahi. */
    public function setupStatus(): array
    {
        return $this->requestJson('GET', '/api/v1/setup/status');
    }

    /**
     * Pehla admin banao (one-time token server console par pehle
     * start par chhapta hai). Naya admin login ho jata hai.
     */
    public function setup(string $email, string $password, string $setupToken): array
    {
        $data = $this->requestJson('POST', '/api/v1/setup', [
            'email' => $email,
            'password' => $password,
            'setup_token' => $setupToken,
        ]);
        return self::unwrap($data, 'user');
    }

    private function clearAuthState(): void
    {
        $this->cookies = [];
        $this->csrfToken = null;
        $this->user = null;
    }

    /** @param mixed $code */
    private static function checkMfaCode($code): string
    {
        if (is_int($code)) {
            $code = sprintf('%06d', $code);
        }
        if (!is_string($code) || trim($code) === '') {
            throw new ValidationError(
                'MFA code khali nahi ho sakta / MFA code is required'
            );
        }
        return trim($code);
    }

    /**
     * Login; session cookie store hota hai. User dict return.
     *
     * MFA account par password kadam akela session NAHI banata.
     * Bina code ke MfaRequiredError aayega (challengeToken ke saath;
     * local auth state saaf ho jata hai taaki purana session is
     * login jaisa na lage) aur completeMfaLogin() se poora karo.
     * Ya options mein 'mfa_code' do (TOTP/recovery, sirf server
     * maange tab istemaal) ya 'mfa_code_provider' callable jo
     * ['challenge_token','expires_at','message_hi',
     * 'message_hinglish'] lekar code return kare (null/'' return
     * karne par wahi MfaRequiredError phir aayega). Koi bypass
     * nahi: session tabhi banta hai jab server dusra kadam maane.
     *
     * @param array<string,mixed> $options mfa_code|mfa_code_provider
     */
    public function login(string $email, string $password, array $options = []): array
    {
        $mfaCode = $options['mfa_code'] ?? null;
        $provider = $options['mfa_code_provider'] ?? null;
        if ($mfaCode !== null && $provider !== null) {
            throw new ValidationError('mfa_code ya mfa_code_provider, dono nahi / pass one');
        }
        if ($mfaCode !== null) {
            $mfaCode = self::checkMfaCode($mfaCode);
        }
        if ($provider !== null && !is_callable($provider)) {
            throw new ValidationError('mfa_code_provider callable hona chahiye');
        }
        // Audit3 L2: har login koshish pehle local auth saaf karti
        // hai, taaki fail account-switch par purana session me()
        // mein purana user na dikhaye.
        $this->clearAuthState();
        $data = $this->requestJson('POST', '/api/v1/auth/login', [
            'email' => $email,
            'password' => $password,
        ]);
        if (is_array($data) && !empty($data['mfa_required'])) {
            $challenge = $data['challenge_token'] ?? null;
            if (!is_string($challenge) || $challenge === '') {
                throw new ProtocolError(
                    'Server ne mfa_required bheja par challenge_token nahi',
                    null,
                    200
                );
            }
            $this->clearAuthState();
            $required = new MfaRequiredError(
                $data['message_hi'] ?? $data['message_hinglish']
                    ?? 'Password sahi hai. Ab authenticator app ka code dalo.',
                $challenge,
                $data['expires_at'] ?? null,
                $data['message_hi'] ?? null,
                $data['message_hinglish'] ?? null,
                'Password accepted; MFA code required.'
            );
            $code = $mfaCode;
            if ($code === null && $provider !== null) {
                $code = $provider([
                    'challenge_token' => $challenge,
                    'expires_at' => $data['expires_at'] ?? null,
                    'message_hi' => $data['message_hi'] ?? null,
                    'message_hinglish' => $data['message_hinglish'] ?? null,
                ]);
                if ($code === null
                    || (is_string($code) && trim($code) === '')
                ) {
                    throw $required;
                }
                $code = self::checkMfaCode($code);
            }
            if ($code === null) {
                throw $required;
            }
            return $this->completeMfaLogin($challenge, $code);
        }
        return self::unwrap($data, 'user');
    }

    /**
     * Dusra login kadam (Task 92): challenge + TOTP/recovery code
     * -> session. Galat/expired/burned challenge par AuthError
     * (code mfa_invalid); session nahi banta. Challenge short-lived
     * aur attempt-capped hai — mar jaye to login() se phir shuru.
     *
     * @param mixed $code string|int
     */
    public function completeMfaLogin(string $challengeToken, $code): array
    {
        if (trim($challengeToken) === '') {
            throw new ValidationError(
                'challenge_token khali nahi ho sakta / challenge_token is required'
            );
        }
        $code = self::checkMfaCode($code);
        $this->clearAuthState();
        $data = $this->requestJson('POST', '/api/v1/auth/login/mfa', [
            'challenge_token' => trim($challengeToken),
            'code' => $code,
        ]);
        return self::unwrap($data, 'user');
    }

    /** Server-side logout + local cookies/CSRF hamesha saaf. */
    public function logout(): void
    {
        try {
            $this->requestJson('POST', '/api/v1/auth/logout', new \stdClass());
        } finally {
            $this->clearAuthState();
        }
    }

    /** Current user; login na ho to AuthError. CSRF bhi refresh. */
    public function me(): array
    {
        $data = $this->requestJson('GET', '/api/v1/auth/me');
        return self::unwrap($data, 'user');
    }

    // ------------------------------------------------------------ table admin

    /** @return array<int,string> jin tables ko ye user padh sakta hai */
    public function listTables(): array
    {
        $data = $this->requestJson('GET', '/api/v1/tables');
        if (is_array($data) && isset($data['tables'])) {
            return $data['tables'];
        }
        return is_array($data) ? $data : [];
    }

    /**
     * Table banao (admin). $columns list of dicts, jaise
     * ['name' => 'balance', 'type' => 'int', 'required' => true];
     * server types: text/int/real/bool/datetime/json/reference.
     *
     * @param array<int,array<string,mixed>> $columns
     */
    public function createTable(string $name, array $columns): array
    {
        self::checkTable($name);
        $data = $this->requestJson('POST', '/api/v1/tables', [
            'name' => $name,
            'columns' => $columns,
        ]);
        return self::unwrap($data, 'table');
    }

    public function describeTable(string $name): array
    {
        self::checkTable($name);
        $data = $this->requestJson('GET', '/api/v1/tables/' . $name);
        return self::unwrap($data, 'table');
    }

    /**
     * Admin: table kholo/band karo. Rules: 'admin'/'member'/'public'.
     * Options: read_rule, write_rule, owner_only.
     *
     * @param array<string,mixed> $options
     */
    public function setTablePermissions(string $name, array $options): array
    {
        self::checkTable($name);
        $body = [];
        foreach (['read_rule', 'write_rule', 'owner_only'] as $key) {
            if (array_key_exists($key, $options) && $options[$key] !== null) {
                $body[$key] = $options[$key];
            }
        }
        $data = $this->requestJson(
            'PATCH',
            '/api/v1/tables/' . $name . '/permissions',
            $body === [] ? new \stdClass() : $body
        );
        return self::unwrap($data, 'table');
    }

    // ------------------------------------------------------------ table CRUD

    /**
     * Ek page: ['rows','limit','offset','total','next_cursor'].
     *
     * Options: filters (GharFilter[] ya [column, op, value] triples),
     * sort ('-balance' jaisa), limit (default 50, max 100), offset,
     * cursor (pichhle page ka next_cursor — keyset seek, gehrai par
     * bhi utna hi tez; offset ke saath dono nahi).
     *
     * Operators: eq/ne/gt/gte/lt/lte/contains/search/search_hi/in/
     * is_null. search = har shabd exact mile (Task 60); search_hi =
     * Hindi-samajhkar khoj — synonyms/nukta-fold/Hinglish (Task 111);
     * exact search/contains nukta ka farq rakhte hain. Har filter
     * filter=column:op:<JSON value> jata hai taaki type bane rahein.
     *
     * @param array<string,mixed> $options
     */
    public function listRows(string $table, array $options = []): array
    {
        self::checkTable($table);
        $limit = array_key_exists('limit', $options) ? $options['limit'] : 50;
        $offset = isset($options['offset']) ? (int) $options['offset'] : 0;
        $cursor = $options['cursor'] ?? null;
        if ($limit !== null && !is_int($limit)) {
            throw new ValidationError('limit int ya null ho');
        }
        self::checkPagination($limit, $offset);
        if ($cursor !== null && $offset !== 0) {
            throw new ValidationError('offset ya cursor, dono nahi / pass either offset or cursor');
        }
        $params = [['offset', (string) $offset]];
        if ($cursor !== null) {
            $params[] = ['cursor', (string) $cursor];
        }
        if ($limit !== null) {
            $params[] = ['limit', (string) $limit];
        }
        if (!empty($options['sort'])) {
            $params[] = ['sort', (string) $options['sort']];
        }
        foreach (($options['filters'] ?? []) as $item) {
            if ($item instanceof GharFilter) {
                $filter = $item;
            } elseif (is_array($item) && count($item) === 3) {
                $filter = new GharFilter(
                    (string) $item[0],
                    (string) $item[1],
                    $item[2]
                );
            } else {
                throw new ValidationError(
                    'Filter GharFilter ya [column, operator, value] hona chahiye'
                );
            }
            if (!in_array($filter->op, self::FILTER_OPS, true)) {
                throw new ValidationError(
                    "Unknown filter operator '{$filter->op}'; allowed: "
                    . implode(', ', self::FILTER_OPS)
                );
            }
            $params[] = ['filter', $filter->encode()];
        }
        return $this->requestJson(
            'GET',
            '/api/v1/tables/' . $table . '/rows',
            null,
            $params
        );
    }

    /**
     * Har matching row yield karo, paging khud (keyset cursor jab
     * server de, warna offset fallback purane server ke liye).
     * Options listRows wale, plus page_size (default 100).
     *
     * @param array<string,mixed> $options
     * @return \Generator<int,array<string,mixed>>
     */
    public function iterRows(string $table, array $options = []): \Generator
    {
        $pageSize = isset($options['page_size'])
            ? (int) $options['page_size'] : 100;
        unset($options['page_size']);
        $offset = isset($options['offset']) ? (int) $options['offset'] : 0;
        $cursor = $options['cursor'] ?? null;
        unset($options['offset'], $options['cursor'], $options['limit']);
        while (true) {
            $pageOptions = $options;
            $pageOptions['limit'] = $pageSize;
            $pageOptions['offset'] = $offset;
            $pageOptions['cursor'] = $cursor;
            $page = $this->listRows($table, $pageOptions);
            $rows = (is_array($page) && isset($page['rows']))
                ? $page['rows'] : [];
            foreach ($rows as $row) {
                yield $row;
            }
            if ($rows === []) {
                return;
            }
            $cursor = $page['next_cursor'] ?? null;
            if ($cursor) {
                $offset = 0;
                continue;
            }
            if (is_array($page) && array_key_exists('next_cursor', $page)) {
                return; // server kehta hai: aur page nahi
            }
            $offset += count($rows);
            $total = $page['total'] ?? null;
            if (($total !== null && $offset >= $total)
                || count($rows) < $pageSize
            ) {
                return;
            }
        }
    }

    /** @param mixed $rowId */
    public function getRow(string $table, $rowId): array
    {
        self::checkTable($table);
        $data = $this->requestJson(
            'GET',
            '/api/v1/tables/' . $table . '/rows/' . self::checkId($rowId, 'row id')
        );
        return self::unwrap($data, 'row');
    }

    /** @param array<string,mixed> $values */
    public function insertRow(string $table, array $values): array
    {
        self::checkTable($table);
        $data = $this->requestJson(
            'POST',
            '/api/v1/tables/' . $table . '/rows',
            $values === [] ? new \stdClass() : $values
        );
        return self::unwrap($data, 'row');
    }

    /**
     * @param mixed $rowId
     * @param array<string,mixed> $values non-empty
     */
    public function updateRow(string $table, $rowId, array $values): array
    {
        self::checkTable($table);
        if ($values === []) {
            throw new ValidationError('values non-empty array hona chahiye');
        }
        $data = $this->requestJson(
            'PATCH',
            '/api/v1/tables/' . $table . '/rows/' . self::checkId($rowId, 'row id'),
            $values
        );
        return self::unwrap($data, 'row');
    }

    /** @param mixed $rowId */
    public function deleteRow(string $table, $rowId): array
    {
        self::checkTable($table);
        return $this->requestJson(
            'DELETE',
            '/api/v1/tables/' . $table . '/rows/' . self::checkId($rowId, 'row id')
        );
    }

    // --------------------------------------- reference / search_hi / CSV

    /**
     * Reference column ke picker options (Task 110/116):
     * ['options' => [['id','label']...], 'total', 'truncated', ...]
     * — sirf woh rows jo tumhe dikh sakti hain; hidden column kabhi
     * search/show nahi hota. Options: q (literal substring visible
     * label/id par), limit 1..500 (default 100), selected (current
     * value pehle pin, sirf visible ho tab).
     *
     * @param array<string,mixed> $options
     */
    public function referenceOptions(
        string $table,
        string $column,
        array $options = []
    ): array {
        self::checkTable($table);
        if (preg_match(self::TABLE_RE, $column) !== 1) {
            throw new ValidationError("Invalid column name '$column'");
        }
        $limit = isset($options['limit']) ? $options['limit'] : 100;
        if (!is_int($limit) || $limit < 1 || $limit > 500) {
            throw new ValidationError('limit 1..500 ka int ho');
        }
        $selected = $options['selected'] ?? null;
        if ($selected !== null
            && (!is_int($selected) || $selected < 1)
        ) {
            throw new ValidationError('selected positive int ho');
        }
        $params = [['limit', (string) $limit]];
        if (!empty($options['q'])) {
            $params[] = ['q', (string) $options['q']];
        }
        if ($selected !== null) {
            $params[] = ['selected', (string) $selected];
        }
        return $this->requestJson(
            'GET',
            '/api/v1/tables/' . $table . '/reference-options/' . $column,
            null,
            $params
        );
    }

    /**
     * Hindi-samajhkar khoj (Task 111): kitabein mein 'kitab' se
     * पुस्तक bhi milegi, क़िला/किला fold honge — sirf is mode
     * mein; exact search/contains nukta ka farq rakhte hain.
     * Options listRows wale (sort/limit/offset/cursor/filters).
     *
     * @param array<string,mixed> $options
     */
    public function searchHi(
        string $table,
        string $column,
        string $term,
        array $options = []
    ): array {
        if (trim($term) === '') {
            throw new ValidationError(
                'search_hi ko asal shabd chahiye / term is required'
            );
        }
        $filters = [new GharFilter($column, 'search_hi', $term)];
        foreach (($options['filters'] ?? []) as $extra) {
            $filters[] = $extra;
        }
        $options['filters'] = $filters;
        return $this->listRows($table, $options);
    }

    /**
     * CSV import dry-run (Task 95): .csv pehle upload jail mein ho
     * (uploadFile pehle). Plan return hota hai — kuch likha nahi
     * jata. $mapping CSV header -> column naam (ya null ignore);
     * null = exact-name suggestions.
     *
     * @param array<string,string|null>|null $mapping
     */
    public function previewCsvImport(
        string $table,
        string $fileId,
        ?array $mapping = null
    ): array {
        self::checkTable($table);
        $body = ['file_id' => $fileId];
        if ($mapping !== null) {
            $body['mapping'] = $mapping;
        }
        $data = $this->requestJson(
            'POST',
            '/api/v1/tables/' . $table . '/import/preview',
            $body
        );
        return self::unwrap($data, 'import');
    }

    /**
     * Jailed .csv import karo (Task 95). $mode 'all_or_nothing'
     * (default: ek bhi row error to kuch import nahi) ya
     * 'skip_errors'. Rows tumhare naam; hidden column import nahi
     * ho sakta.
     *
     * @param array<string,string|null>|null $mapping
     */
    public function importCsv(
        string $table,
        string $fileId,
        ?array $mapping = null,
        string $mode = 'all_or_nothing'
    ): array {
        self::checkTable($table);
        if (!in_array($mode, ['all_or_nothing', 'skip_errors'], true)) {
            throw new ValidationError('mode all_or_nothing ya skip_errors ho');
        }
        $body = ['file_id' => $fileId, 'mode' => $mode];
        if ($mapping !== null) {
            $body['mapping'] = $mapping;
        }
        $data = $this->requestJson(
            'POST',
            '/api/v1/tables/' . $table . '/import',
            $body
        );
        return self::unwrap($data, 'import');
    }

    /**
     * Upload + import ek call mein. Options: filename (.csv par
     * khatm ho), mapping, mode, preview_only. Uploaded file jail
     * mein rehti hai.
     *
     * @param array<string,mixed> $options
     */
    public function importCsvFile(
        string $table,
        string $bytes,
        array $options = []
    ): array {
        $record = $this->uploadFile(
            $bytes,
            $options['filename'] ?? 'import.csv'
        );
        if (!empty($options['preview_only'])) {
            return $this->previewCsvImport(
                $table,
                $record['id'],
                $options['mapping'] ?? null
            );
        }
        return $this->importCsv(
            $table,
            $record['id'],
            $options['mapping'] ?? null,
            $options['mode'] ?? 'all_or_nothing'
        );
    }

    /**
     * Formula-safe CSV export (Task 103). Return:
     * ['body','text','filename','exported_rows','total_rows',
     * 'truncated'] — truncation (10,000-row / 16 MiB caps) report
     * hota hai, chhupa nahi. Hidden column member ko export nahi
     * hota; owner-only rules lagte hain.
     *
     * @return array<string,mixed>
     */
    public function exportCsv(string $table): array
    {
        self::checkTable($table);
        $path = '/api/v1/tables/' . $table . '/export.csv';
        [$status, $raw, $respHeaders] = $this->rawRequest(
            'GET',
            $this->baseUrl . $path,
            $this->headerLines([], $path),
            null
        );
        if ($status >= 400) {
            $payload = json_decode($raw, true);
            throw errorFromEnvelope(
                $status,
                is_array($payload) ? ($payload['error'] ?? []) : [],
                self::retryAfter($respHeaders)
            );
        }
        $headerValue = static function (string $name) use ($respHeaders) {
            foreach ($respHeaders as $line) {
                if (stripos($line, $name . ':') === 0) {
                    return trim(substr($line, strlen($name) + 1));
                }
            }
            return null;
        };
        $intHeader = static function (string $name) use ($headerValue) {
            $value = $headerValue($name);
            return ($value !== null && is_numeric($value))
                ? (int) $value : null;
        };
        $filename = $table . '.csv';
        $disposition = $headerValue('Content-Disposition');
        if ($disposition !== null
            && preg_match('/filename="([^"]+)"/', $disposition, $m) === 1
        ) {
            $filename = $m[1];
        }
        $text = $raw;
        if (strpos($text, "\xEF\xBB\xBF") === 0) {
            $text = substr($text, 3); // UTF-8 BOM
        }
        return [
            'body' => $raw,
            'text' => $text,
            'filename' => $filename,
            'exported_rows' => $intHeader('X-GharBase-Exported-Rows'),
            'total_rows' => $intHeader('X-GharBase-Total-Rows'),
            'truncated' => strtolower(
                (string) $headerValue('X-GharBase-Truncated')
            ) === 'true',
        ];
    }

    // ------------------------------------------------------------ webhooks

    /** ['webhooks' => [...], 'counts' => [...]] — admin session hi. */
    public function listWebhooks(): array
    {
        return $this->requestJson('GET', '/api/v1/webhooks');
    }

    /**
     * Webhook banao (admin). $url public HTTPS ho (SSRF rules
     * server par). Return ['webhook','signing_secret','warning_*']
     * — secret sirf ek baar dikhta hai; abhi copy karo, log mat
     * karo. Payload mein sirf id + configured fields; hidden
     * column kabhi bahar nahi, configure karne par bhi nahi.
     *
     * @param array<string,mixed> $options events|tables|fields
     */
    public function createWebhook(
        string $name,
        string $url,
        array $options = []
    ): array {
        $body = ['name' => $name, 'url' => $url];
        foreach (['events', 'tables', 'fields'] as $key) {
            if (array_key_exists($key, $options)
                && $options[$key] !== null
            ) {
                $body[$key] = $options[$key];
            }
        }
        return $this->requestJson('POST', '/api/v1/webhooks', $body);
    }

    /** @param mixed $webhookId */
    public function getWebhook($webhookId): array
    {
        return $this->requestJson(
            'GET',
            '/api/v1/webhooks/' . self::checkId($webhookId, 'webhook id')
        );
    }

    /**
     * name/url/events/tables/fields/enabled patch karo (admin).
     * Galat keys client par hi refuse.
     *
     * @param mixed $webhookId
     * @param array<string,mixed> $changes
     */
    public function updateWebhook($webhookId, array $changes): array
    {
        $allowed = ['name', 'url', 'events', 'tables', 'fields', 'enabled'];
        $unknown = array_diff(array_keys($changes), $allowed);
        if ($unknown !== [] || $changes === []) {
            throw new ValidationError(
                'updateWebhook keys ' . implode(', ', $allowed)
                . ' mein se hon; galat: ' . implode(', ', $unknown)
            );
        }
        $data = $this->requestJson(
            'PATCH',
            '/api/v1/webhooks/' . self::checkId($webhookId, 'webhook id'),
            $changes
        );
        return self::unwrap($data, 'webhook');
    }

    /** @param mixed $webhookId */
    public function deleteWebhook($webhookId): array
    {
        return $this->requestJson(
            'DELETE',
            '/api/v1/webhooks/' . self::checkId($webhookId, 'webhook id')
        );
    }

    /**
     * Naya signing secret, ek baar dikhta hai; purana turant band.
     *
     * @param mixed $webhookId
     */
    public function rotateWebhookSecret($webhookId): array
    {
        return $this->requestJson(
            'POST',
            '/api/v1/webhooks/' . self::checkId($webhookId, 'webhook id')
                . '/rotate-secret',
            new \stdClass()
        );
    }

    /**
     * Test delivery queue + ek bounded koshish abhi; return
     * ['delivery' => {...}] (fail queue mein rehta hai).
     *
     * @param mixed $webhookId
     */
    public function testWebhook($webhookId): array
    {
        return $this->requestJson(
            'POST',
            '/api/v1/webhooks/' . self::checkId($webhookId, 'webhook id')
                . '/test',
            new \stdClass()
        );
    }

    // ------------------------------------------------------------ files

    /**
     * Ek file upload karo; file record {id, ...} return.
     *
     * Wire format (Task 35): raw bytes body mein
     * POST /api/v1/files?filename=<name> — multipart NAHI. Server
     * extension + magic bytes + quota phir check karta hai;
     * filename extension allowlist mein ho (png/jpg/gif/webp/pdf/
     * txt/csv/md/zip/docx/xlsx).
     */
    public function uploadFile(string $bytes, string $filename): array
    {
        $safeName = trim((string) preg_replace(
            '/[\r\n"\\\\\/]/',
            '_',
            $filename
        ));
        $dot = strrpos($safeName, '.');
        $ext = $dot === false
            ? '' : strtolower(substr($safeName, $dot + 1));
        if (!in_array($ext, self::ALLOWED_EXTS, true)) {
            throw new ValidationError(
                "filename extension '" . ($ext === '' ? '(none)' : $ext)
                . "' allowed nahi hai; chalega: "
                . implode(', ', self::ALLOWED_EXTS)
                . " — filename='note.txt' jaisa naam do"
            );
        }
        $this->ensureCsrf();
        $url = $this->baseUrl . '/api/v1/files?filename='
            . rawurlencode($safeName);
        [$status, $raw, $respHeaders] = $this->rawRequest(
            'POST',
            $url,
            $this->headerLines(
                ['Content-Type' => 'application/octet-stream'],
                '/api/v1/files'
            ),
            $bytes
        );
        $payload = json_decode($raw, true);
        if (!is_array($payload) || !array_key_exists('ok', $payload)) {
            if ($status >= 400) {
                throw errorFromEnvelope(
                    $status,
                    [],
                    self::retryAfter($respHeaders)
                );
            }
            throw new ProtocolError(
                'Upload response JSON envelope nahi hai',
                null,
                $status
            );
        }
        if ($payload['ok'] === true) {
            $data = $payload['data'] ?? [];
            return self::unwrap($data, 'file');
        }
        throw errorFromEnvelope(
            $status,
            $payload['error'] ?? null,
            self::retryAfter($respHeaders)
        );
    }

    /** Path se file upload karo (filename default basename). */
    public function uploadFileFromPath(
        string $path,
        ?string $filename = null
    ): array {
        $bytes = @file_get_contents($path);
        if ($bytes === false) {
            throw new ValidationError("File padh nahi paye: $path");
        }
        return $this->uploadFile($bytes, $filename ?? basename($path));
    }

    /**
     * ['files' => [...], 'limit', 'offset', 'total'].
     * Server gap (Task 35): server sirf files deta hai — total
     * nahi. limit/offset request echo hain; total null rehta hai
     * jab tak server na bheje (kabhi fake nahi).
     */
    public function listFiles(?int $limit = 50, int $offset = 0): array
    {
        self::checkPagination($limit, $offset);
        $params = [['offset', (string) $offset]];
        if ($limit !== null) {
            $params[] = ['limit', (string) $limit];
        }
        $data = $this->requestJson('GET', '/api/v1/files', null, $params);
        if (is_array($data)) {
            if (!array_key_exists('limit', $data)) {
                $data['limit'] = $limit;
            }
            if (!array_key_exists('offset', $data)) {
                $data['offset'] = $offset;
            }
            if (!array_key_exists('total', $data)) {
                $data['total'] = null;
            }
        }
        return $data;
    }

    /**
     * Ek file ke raw bytes (envelope nahi).
     *
     * @param mixed $fileId
     */
    public function downloadFile($fileId): string
    {
        $path = '/api/v1/files/' . self::checkId($fileId, 'file id');
        [$status, $raw, $respHeaders] = $this->rawRequest(
            'GET',
            $this->baseUrl . $path,
            $this->headerLines([], $path),
            null
        );
        if ($status >= 400) {
            $payload = json_decode($raw, true);
            throw errorFromEnvelope(
                $status,
                is_array($payload) ? ($payload['error'] ?? []) : [],
                self::retryAfter($respHeaders)
            );
        }
        return $raw;
    }

    /**
     * File $dest path par download karo; likha path return.
     *
     * @param mixed $fileId
     */
    public function downloadTo($fileId, string $dest): string
    {
        $bytes = $this->downloadFile($fileId);
        if (@file_put_contents($dest, $bytes) === false) {
            throw new ValidationError("File likh nahi paye: $dest");
        }
        return $dest;
    }

    /**
     * Apni ek file delete karo; ['deleted' => true, 'id'] return.
     *
     * @param mixed $fileId
     */
    public function deleteFile($fileId): array
    {
        return $this->requestJson(
            'DELETE',
            '/api/v1/files/' . self::checkId($fileId, 'file id')
        );
    }

    // ------------------------------------------------------------ realtime

    /**
     * Realtime events suno: GET /api/v1/events?table=<table>
     * (Task 35; table zaroori hai — all-tables stream nahi hai).
     *
     * Har GharBaseEvent par $onEvent(GharBaseEvent) chalta hai;
     * callback false return kare to stream band karke return.
     * Events row.created / row.updated / row.deleted hain,
     * data = ['table' => ..., 'row' => [...]]. Heartbeat comment
     * frames skip hote hain. $timeoutSeconds null = lambe samay
     * tak suno (har read par utna intezaar; timeout par return).
     * Return: kitne event mile.
     */
    public function subscribe(
        string $table,
        callable $onEvent,
        ?float $timeoutSeconds = null
    ): int {
        self::checkTable($table);
        $url = $this->baseUrl . '/api/v1/events?table='
            . rawurlencode($table);
        $httpOptions = [
            'method' => 'GET',
            'header' => implode("\r\n", $this->headerLines(
                ['Accept' => 'text/event-stream'],
                '/api/v1/events'
            )),
            'ignore_errors' => true,
            'follow_location' => 0,
        ];
        if ($timeoutSeconds !== null) {
            $httpOptions['timeout'] = $timeoutSeconds;
        }
        $context = stream_context_create([
            'http' => $httpOptions,
            'ssl' => [
                'verify_peer' => true,
                'verify_peer_name' => true,
            ],
        ]);
        $http_response_header = [];
        $stream = @fopen($url, 'rb', false, $context);
        if ($stream === false) {
            $err = error_get_last();
            throw new NetworkError(
                'GharBase server tak nahi pahunch paye / cannot reach '
                . $this->baseUrl . ': '
                . (isset($err['message']) ? $err['message'] : 'network error')
            );
        }
        $status = 0;
        foreach ($http_response_header as $line) {
            if (preg_match('#^HTTP/\S+ (\d{3})#', $line, $m) === 1) {
                $status = (int) $m[1];
            }
        }
        $this->storeCookies($http_response_header);
        if ($status >= 400) {
            $raw = stream_get_contents($stream);
            fclose($stream);
            $payload = json_decode($raw === false ? '' : $raw, true);
            throw errorFromEnvelope(
                $status,
                is_array($payload) ? ($payload['error'] ?? []) : [],
                self::retryAfter($http_response_header)
            );
        }
        if ($timeoutSeconds !== null) {
            $sec = (int) floor($timeoutSeconds);
            $usec = (int) round(($timeoutSeconds - $sec) * 1000000);
            stream_set_timeout($stream, $sec, $usec);
        }
        $count = 0;
        try {
            foreach (self::parseSse($stream) as $event) {
                $count++;
                if ($onEvent($event) === false) {
                    break;
                }
            }
        } finally {
            fclose($stream);
        }
        return $count;
    }

    /**
     * SSE byte-line stream parse karo (spec: fields, comments,
     * multi-line data:, blank line dispatch).
     *
     * @param resource $stream
     * @return \Generator<int,GharBaseEvent>
     */
    private static function parseSse($stream): \Generator
    {
        $eventName = 'message';
        $dataLines = [];
        $eventId = null;
        $retry = null;
        while (($raw = fgets($stream)) !== false) {
            $line = rtrim($raw, "\r\n");
            if ($line === '') {
                if ($dataLines !== [] || $eventName !== 'message') {
                    $text = implode("\n", $dataLines);
                    $event = new GharBaseEvent();
                    $event->event = $eventName;
                    if ($text === '') {
                        $event->data = null;
                    } else {
                        $decoded = json_decode($text, true);
                        $event->data = json_last_error() === JSON_ERROR_NONE
                            ? $decoded : $text;
                    }
                    $event->id = $eventId;
                    $event->retry = $retry;
                    yield $event;
                }
                $eventName = 'message';
                $dataLines = [];
                $retry = null;
                continue;
            }
            if ($line[0] === ':') {
                continue; // heartbeat comment
            }
            $colon = strpos($line, ':');
            if ($colon === false) {
                $field = $line;
                $value = '';
            } else {
                $field = substr($line, 0, $colon);
                $value = substr($line, $colon + 1);
                if ($value !== '' && $value[0] === ' ') {
                    $value = substr($value, 1);
                }
            }
            if ($field === 'data') {
                $dataLines[] = $value;
            } elseif ($field === 'event') {
                $eventName = $value === '' ? 'message' : $value;
            } elseif ($field === 'id' && strpos($value, "\0") === false) {
                $eventId = $value;
            } elseif ($field === 'retry' && ctype_digit($value)) {
                $retry = (int) $value;
            }
        }
        // Aakhri blank line bina wala event SSE spec se drop hota hai.
    }

    /**
     * Current session token (resume ke liye), ya null logged out
     * par. Password jaisa rakho.
     */
    public function sessionToken(): ?string
    {
        return $this->cookies[$this->sessionCookie]
            ?? $this->cookies['__Host-' . $this->sessionCookie]
            ?? null;
    }
}
