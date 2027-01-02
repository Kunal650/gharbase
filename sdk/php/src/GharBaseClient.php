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
    private const COLUMN_RE = '/^[a-z][a-z0-9_]{0,62}$/';
    private const OPS = [
        'eq', 'ne', 'gt', 'gte', 'lt', 'lte', 'contains', 'search',
        'search_hi', 'in', 'is_null',
    ];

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
        // Audit4 L1: column/op seedha filter grammar mein jate
        // hain, isliye dono allowlist se jaanche jate hain; aur
        // JSON na ban paye (INF/NAN, galat UTF-8, recursion) to
        // chupchaap null bhejne ki jagah saaf error.
        if (preg_match(self::COLUMN_RE, $this->column) !== 1) {
            throw new ValidationError(
                "Invalid filter column '{$this->column}': "
                . '^[a-z][a-z0-9_]{0,62}$ se mile'
            );
        }
        if (!in_array($this->op, self::OPS, true)) {
            throw new ValidationError(
                "Unknown filter operator '{$this->op}'; allowed: "
                . implode(', ', self::OPS)
            );
        }
        $json = json_encode(
            $this->value,
            JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
        );
        if ($json === false) {
            throw new ValidationError(
                'Filter value JSON mein nahi badla: '
                . json_last_error_msg()
            );
        }
        return $this->column . ':' . $this->op . ':' . $json;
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
 *                  (Task 33 contract; baaki routes 403 dete hain).
 *                  Audit4 L2 exact scope: key har table route par
 *                  jati hai — tables list/create, describe/
 *                  permissions, rows CRUD, reference options,
 *                  export.csv, CSV import (preview samet). Server
 *                  har route par key ke read/write/admin scope ki
 *                  jaanch karta hai, isliye admin-scope key table
 *                  bana/permissions badal sakti hai. Auth/files/
 *                  webhooks/events par key kabhi nahi jati.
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
    private const MAX_BODY_BYTES = 16 * 1024 * 1024; // JSON/error/download cap
    private const MAX_SSE_BYTES = 1024 * 1024; // ek SSE line/event cap
    // Audit10 L7: default iterRows page bound; options
    // 'max_pages' => null is the explicit unbounded opt-out.
    public const DEFAULT_MAX_PAGES = 10000;
    private const MIN_RETRY_MS = 250;
    private const MAX_RETRY_MS = 30000;
    // Server extension allowlist (storage.py); client par bhi check
    // taaki error bytes bhejne se pehle saaf mile.
    private const ALLOWED_EXTS = [
        'png', 'jpg', 'jpeg', 'gif', 'webp', 'pdf', 'txt', 'csv',
        'md', 'zip', 'docx', 'xlsx',
    ];

    private string $baseUrl;
    private string $scheme;
    private string $host;
    private float $timeout;
    private string $sessionCookie;
    private ?string $apiKey;
    private string $language;
    /** @var array<string,array{value:string,path:string,secure:bool,expires:?int}> */
    private array $cookies = [];
    private ?string $csrfToken = null;
    /** @var array<string,mixed>|null */
    public ?array $user = null;

    /** @param array<string,mixed> $options */
    public function __construct(string $baseUrl, array $options = [])
    {
        [$normalized, $scheme, $host] = self::validateBaseUrl($baseUrl);
        $this->baseUrl = $normalized;
        $this->scheme = $scheme;
        $this->host = $host;
        $this->timeout = isset($options['timeout'])
            ? (float) $options['timeout'] : 15.0;
        // Audit4 L11: header mein jane wali har config string
        // CRLF-mukt aur asal string honi chahiye; warna header
        // splitting ka raasta khulta hai.
        foreach (['session_cookie', 'api_key', 'language',
                  'session_token'] as $key) {
            if (isset($options[$key])) {
                if (!is_string($options[$key])) {
                    throw new ValidationError("$key string hona chahiye");
                }
                self::assertNoCrlf($options[$key], $key);
            }
        }
        $this->sessionCookie = isset($options['session_cookie'])
            ? (string) $options['session_cookie'] : 'gb_session';
        if (preg_match('/^[!#$%&\'*+\-.^_`|~0-9A-Za-z]+$/', $this->sessionCookie) !== 1) {
            throw new ValidationError('session_cookie naam galat hai');
        }
        $this->apiKey = isset($options['api_key'])
            ? (string) $options['api_key'] : null;
        if ($this->apiKey === '') {
            $this->apiKey = null;
        }
        if ($this->apiKey !== null && self::isBadToken($this->apiKey)) {
            throw new ValidationError(
                'api_key mein whitespace/;/control nahi ho sakta'
            );
        }
        $this->language = isset($options['language'])
            ? (string) $options['language'] : 'hi';
        if (strpos($this->language, "\r") !== false
            || strpos($this->language, "\n") !== false
        ) {
            throw new ValidationError('language mein CR/LF nahi ho sakta');
        }
        if (!empty($options['session_token'])) {
            $token = (string) $options['session_token'];
            if (self::isBadToken($token)) {
                throw new ValidationError(
                    'session_token mein whitespace/;/control nahi ho sakta'
                );
            }
            if (strpos($this->sessionCookie, '__Host-') === 0
                && $this->scheme !== 'https'
            ) {
                throw new ValidationError(
                    '__Host- cookie http par nahi chalegi'
                );
            }
            $this->cookies[$this->sessionCookie] = [
                'value' => $token,
                'path' => '/',
                'secure' => strpos($this->sessionCookie, '__Host-') === 0,
                'expires' => null,
            ];
        }
    }

    /**
     * Base URL sakht validate + normalize. Raw URL error mein
     * kabhi nahi jata (userinfo password leak na ho).
     *
     * @return array{0:string,1:string,2:string} [baseUrl, scheme, host]
     */

    /**
     * Audit37 platform L2: registrable-label TLD-variant
     * matching (fake-TLD final labels, DDNS/tunnel/VPN
     * registrable labels under any TLD, metadata.<cloud>
     * .<any-tail>, metadata-prefix registrable labels).
     * Legit: example.com, intel.com, hostinger.com,
     * x.vercel.app, siemens.example.com; SDK LAN/private
     * deliberate accepts untouched.
     */
    private static function audit37HostBlocked(string $host): bool
    {
        $labels = explode('.', strtolower(rtrim($host, '.')));
        $final = [
        'switchbot', 'meross', 'tapo', 'kasa', 'wyze', 'blink', 'ring',
        'nest', 'arlo', 'eufy', 'reolink', 'dahua', 'hikvision',
        'uniview', 'axis', 'hanwha', 'bosch', 'panasonic', 'sony',
        'samsung', 'lg', 'sharp', 'sanyo', 'jvc', 'kenwood', 'clarion',
        'alpine', 'gskill', 'teamgroup', 'pny', 'lexar', 'adata',
        'corsair', 'kingston', 'crucial', 'wd', 'seagate', 'toshiba',
        'hitachi', 'sandisk', 'micron', 'skhynix', 'kioxia', 'phison',
        'siliconmotion', 'marvell', 'broadcom', 'qualcomm', 'mediatek',
        'realtek', 'atheros', 'ralink', 'intel', 'amd', 'nvidia', 'arm',
        'riscv', 'sifive', 'ambarella', 'novatek', 'hisilicon',
        'rockchip', 'allwinner', 'amlogic', 'unisoc', 'spreadtrum',
        'exynos', 'kirin', 'tensor', 'snapdragon', 'dimensity', 'helio',
        // Audit38 L2 next fake-TLD final labels.
        'dji', 'autel', 'skydio', 'parrot', 'ehang', 'joby', 'archer',
        'lilium', 'volocopter', 'eviation', 'pipistrel', 'diamond',
        'cirrus', 'cessna', 'piper', 'beechcraft', 'mooney', 'robinson',
        'bell', 'sikorsky', 'leonardo', 'airbus', 'boeing', 'lockheed',
        'northrop', 'raytheon', 'bae', 'thales', 'safran', 'rollsroyce',
        'collins', 'parker', 'eaton', 'legrand', 'vertiv', 'apc',
        'cyberpower', 'tripplite', 'belkin', 'linksys', 'netgear', 'dlink',
        'asus', 'acer', 'biostar', 'foxconn', 'pegatron', 'quanta',
        'compal', 'wistron', 'inventec', 'flex', 'jabil', 'sanmina',
        'celestica', 'benchmark', 'plexus', 'kimball', 'scanfil', 'kitron',
        'prevas', 'semcon', 'afry', 'sweco', 'wsp', 'aecom', 'jacobs',
        'fluor', 'bechtel', 'kbr', 'wood', 'worley', 'technip', 'saipem',
        'subsea7', 'bakerhughes', 'halliburton', 'schlumberger',
        'weatherford', 'nov', 'aker', 'equinor', 'shell', 'exxon',
        'chevron', 'total', 'eni', 'repsol', 'conoco', 'eog', 'pioneer',
        'devon', 'diamondback', 'coterra', 'ovintiv', 'suncor', 'cenovus',
        'imperial', 'husky', 'baytex', 'whitecap', 'vermilion',
        'tourmaline', 'arc', 'peyto', 'birchcliff', 'nuvista', 'paramount',
        'advantage', 'kelt', 'spartan', 'surge', 'tamarack', 'headwater',
        'gear', 'yangarra', 'inplay', 'petrus', 'pinecliff', 'journey',
        'pieridae', 'tidewater', 'keyera', 'pembina', 'altagas', 'gibson',
        'enbridge', 'tcenergy', 'kindermorgan', 'williams', 'oneok',
        'targa', 'mplx', 'energytransfer', 'enterprise', 'magellan',
        'plains', 'buckeye', 'nustar', 'holly', 'marathon', 'valero',
        'pbf', 'cvr', 'delek', 'ugi', 'suburban', 'amerigas', 'ferrellgas',
        'spire', 'atmos', 'onegas', 'southwestgas', 'avista', 'blackhills',
        'northwestern', 'ottertail', 'mdu', 'allete', 'alliant', 'ameren',
        'cms', 'dte', 'duke', 'edison', 'eversource', 'exelon',
        'firstenergy', 'idacorp', 'nextera', 'nisource', 'nrg', 'oge',
        'pge', 'pinnaclewest', 'pnm', 'portlandgeneral', 'sempra',
        'southern', 'unitil', 'wect', 'xcel', 'aes', 'algonquin', 'atco',
        'brookfield', 'capitalpower', 'emera', 'fortis', 'hydroone',
        'innergex', 'northland', 'transalta', 'boralex', 'pattern',
        'clearway',
];
        $ddns = [
        'no-ip', 'ddns', 'dyndns', 'feste-ip', 'spdns', 'goip',
        'selfhost', 'twodns', 'myfritz', 'duckdns', 'localtunnel',
        'pagekite', 'inlets', 'frp', 'nps', 'devtunnels', 'lhr',
        'netmaker', 'nebula', 'defined', 'firezone', 'wireguard',
        'openvpn', 'pritunl', 'outline', 'shadowsocks', 'v2ray', 'ngrok',
        'trycloudflare', 'cfargotunnel', 'ts', 'zerotier', 'netbird',
        'twingate', 'cloudflareaccess', 'banyan', 'perimeter81',
        'catonetworks', 'aryaka', 'cradlepoint', 'peplink', 'teltonika',
        'digi', 'lantronix', 'moxa', 'advantech', 'siemens', 'rockwell',
        'schneider', 'abb', 'noip', 'dynu', 'changeip', 'pinggy', 'zrok',
        'serveo', 'telebit', 'tunnelmole',
        // Audit38 L2 next DDNS/tunnel labels.
        'afraid', 'freedns', 'dynu', 'changeip', 'dnsdynamic', 'entrydns',
        'sitelutions', 'zoneedit', 'easydns', 'dnsexit', 'pinggy', 'zrok',
        'bore', 'localhostrun', 'serveo', 'tunnelmole', 'localxpose',
        'openziti', 'ziti', 'xray', 'trojan', 'hysteria', 'tuic',
        'naiveproxy', 'brook', 'gost', 'wireguard', 'openvpn', 'pritunl',
        'outline', 'shadowsocks', 'v2ray', 'netmaker', 'nebula', 'defined',
        'firezone', 'twingate', 'perimeter81', 'catonetworks', 'aryaka',
        'cradlepoint', 'peplink', 'teltonika', 'digi', 'lantronix', 'moxa',
        'advantech', 'siemens', 'rockwell', 'schneider', 'abb',
];
        $clouds = [
        'hostinger', 'bluehost', 'godaddy', 'namecheap', 'dreamhost',
        'siteground', 'a2hosting', 'inmotion', 'greengeeks', 'hostgator',
        'liquidweb', 'wpengine', 'kinsta', 'pantheon', 'platformsh',
        'acquia', 'heroku', 'render', 'railway', 'flyio', 'deno',
        'netlify', 'vercel', 'surge', 'firebase', 'supabase',
        'planetscale', 'neon', 'turso', 'upstash', 'cockroach',
        'yugabyte', 'tidb', 'singlestore', 'snowflake', 'databricks',
        'confluent', 'aiven', 'instaclustr', 'atlas', 'cosmos',
        'dynamodb', 'firestore', 'spanner', 'bigtable', 'aurora', 'rds',
        'elasticache', 'memorystore', 'valkey', 'dragonfly', 'keydb',
        'garnet', 'memcached', 'hazelcast', 'ignite', 'gridgain',
        'coherence', 'infinispan',
        // Audit38 L2 metadata.<cloud> labels.
        'google', 'azure', 'aws', 'ec2', 'oci', 'gcp', 'openstack',
        'alibaba', 'tencent', 'baidu', 'huawei', 'digitalocean', 'linode',
        'vultr', 'hetzner', 'ovh', 'scaleway', 'upcloud', 'exoscale',
        'kamatera', 'contabo', 'netcup', 'ionos', 'cloudscale', 'civo',
        'latitude', 'cloudstack', 'vsphere', 'proxmox', 'xen', 'kvm',
        'hyperv', 'vmware', 'nutanix', 'oracle', 'ibm', 'akamai',
];
        $prefixes = [
        'metadata-server', 'metadata-api', 'instance-identity',
        'identity-credentials', 'credentials', 'token', 'oauth-token',
        'access-token', 'iam', 'security-credentials', 'meta-data',
        'userdata', 'user-data', 'cloud-init', 'configdrive',
        'latest-metadata', 'instance-token',
        // Audit38 L2 metadata-prefix labels.
        'imds', 'ec2-metadata', 'gce-metadata', 'azure-metadata',
        'oci-metadata', 'alibaba-metadata', 'tencent-metadata',
        'baidu-metadata', 'huawei-metadata', 'openstack-metadata',
        'cloudstack-metadata', 'vsphere-metadata', 'proxmox-metadata',
        'xen-metadata', 'kvm-metadata', 'hyperv-metadata',
        'vmware-metadata', 'nutanix-metadata', 'digitalocean-metadata',
        'linode-metadata', 'vultr-metadata', 'hetzner-metadata',
        'ovh-metadata', 'scaleway-metadata', 'upcloud-metadata',
        'exoscale-metadata', 'kamatera-metadata', 'contabo-metadata',
        'netcup-metadata', 'ionos-metadata', 'cloudscale-metadata',
        'civo-metadata', 'latitude-metadata', 'metadata',
        'metadata-server', 'instance-identity', 'security-credentials',
        'meta-data', 'userdata', 'cloud-init', 'configdrive',
        'instance-data', 'compute-metadata', 'instance-metadata',
        'cloud-metadata', 'metadata-service',
];
        if (in_array(end($labels), $final, true)) {
            return true;
        }
        if (count($labels) === 1) {
            // Audit38 L2: bare metadata names too.
            return in_array($labels[0], $ddns, true)
                || in_array($labels[0], $prefixes, true);
        }
        $idx = count($labels) - 2;
        if (count($labels) >= 3
            && strlen(end($labels)) === 2
            && in_array($labels[count($labels) - 2],
                        ['co', 'com', 'org', 'net', 'ac',
                         'gov', 'edu'], true)) {
            $idx = count($labels) - 3;
        }
        if (in_array($labels[$idx], $ddns, true)
            || in_array($labels[$idx], $prefixes, true)
            || str_ends_with($labels[$idx], '-metadata')) {
            // Audit38 L2: <cloud>-metadata by shape.
            return true;
        }
        for ($i = 0; $i + 2 < count($labels); $i++) {
            if ($labels[$i] === 'metadata'
                && in_array($labels[$i + 1], $clouds, true)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Audit28 platform L2: wildcard-DNS names embedding
     * a private IP (127.0.0.1.sslip.io, 127-0-0-1.nip.io)
     * and loopback/router resolver hosts refuse at
     * config time, like webhooks; a public embedded IP
     * stays legal.
     */
    private static function embeddedPrivateHost(string $host): bool
    {
        $dns = strtolower(rtrim($host, '.'));
        // Audit29 L2: DDNS/tunnel suffixes + metadata.goog.
        foreach (['traefik.me', 'local.gd',
                  'routerlogin.net', 'tplinkwifi.net',
                  'metadata.goog', 'duckdns.org', 'no-ip.org', 'no-ip.com', 'no-ip.biz', 'no-ip.info', 'dynu.net', 'afraid.org', 'mooo.com', 'chickenkiller.com', 'strangled.net', 'ignorelist.com', 'ngrok-free.app', 'ngrok.io', 'ngrok.app', 'trycloudflare.com', 'loca.lt', 'localtunnel.me', 'serveo.net', 'pagekite.me', 'bore.pub', 'localhost.run', 'zrok.io', 'fuf.me', 'ddns.net', 'dyndns.org', 'changeip.com',
                  // Audit30 L2: next DDNS/tunnel +
                  // metadata.* hostnames.
                  'ddnsfree.com', 'dynu.com', 'dyn.com', 'dyndns.com', 'noip.com', 'dnsdynamic.org', 'zoneedit.com', 'dnsmadeeasy.com',
                  'cloudns.net', 'he.net', 'dynv6.net', 'ipv64.net', 'desec.io', 'cfargotunnel.com', 'tunnel.pyjam.as', 'pyjam.as',
                  'expose.dev', 'sharedwithexpose.com', 'instatunnel.my', 'tunnelmole.net', 'tunnelmole.com', 'pinggy.link', 'pinggy.io', 'ssh-j.com',
                  'localhost.direct', 'localtest.me', 'lvh.me', 'vcap.me', 'metadata.server', 'metadata.host', 'metadata.ad', 'metadata.dc',
                  'metadata.site', 'metadata.google.com', 'metadata.azure.internal', 'metadata.local', 'metadata.internal', 'metadata.corp', 'metadata.lan', 'metadata.home',
                  'metadata.private', 'instance-data', 'instance-data.ec2.internal', 'compute-metadata', 'computemetadata', 'metadata.google.internal', 'metadata.exchange',
                  // Audit31 L2: next service suffixes, legacy DynDNS/DDNS/tunnel suffixes and metadata hostnames (gaming/brand final labels zoom/teams/webex/whereby/gather/spatial/vrchat/roblox/minecraft/steam/battle/blizzard/riot/valorant and SDK LAN .localdomain/home.arpa stay deliberate legal).
                  'cloudflareaccess.com', 'ngrok-free.dev', 'telebit.io', 'telebit.cloud', 'ts.net',
                  'netbird.io', 'zerotier.com', 'husarnet.com', 'outray.dev', 'no-ip.net', 'dyndns-home.com',
                  'dyndns-office.com', 'dyndns-remote.com', 'dyndns-server.com', 'dyndns-web.com',
                  'dyndns-wiki.com', 'dyndns-blog.com', 'dyndns-at-home.com', 'dyndns-at-work.com',
                  'dyndns-pics.com', 'dyndns-ip.com', 'dyndns.info', 'dyndns.tv', 'dyndns.ws', 'dyndns.name',
                  'dyndns.mobi', 'dyndns.cc', 'dyndns.pro', 'dyndns.biz', 'dyndns.us', 'homeip.net',
                  'homelinux.com', 'homelinux.net', 'homelinux.org', 'dnsalias.com', 'dnsalias.net',
                  'dnsalias.org', 'dnsdojo.com', 'dontexist.com', 'dontexist.net', 'doomdns.com',
                  'getmyip.com', 'gotdns.com', 'hobby-site.com', 'homeftp.net', 'homeunix.com',
                  'is-a-geek.com', 'is-a-chef.com', 'is-an-engineer.com', 'is-a-linux-user.org',
                  'kicks-ass.net', 'mine.nu', 'selfip.com', 'selfip.net', 'servebbs.com', 'serveftp.net',
                  'servegame.org', 'servehttp.com', 'serveirc.com', 'servemp3.com', 'servep2p.com',
                  'servepics.com', 'servequake.com', 'serveusers.com', 'simple-url.com', 'thruhere.net',
                  'freeddns.org', 'ddns.me', 'dynu.org', 'changeip.net', 'changeip.org', 'dnsdynamic.net',
                  'zoneedit.net', 'cloudns.org', 'metadata.azure.com', 'imds.azure.com', 'instance-metadata',
                  'instance-metadata.internal', 'cloud-metadata', 'cloud-metadata.internal',
                  'openstack-metadata', 'metadata-service', 'metadata-service.internal',
                  'instance-data-compute', 'metadata-compute', 'compute-metadata.internal',
                  'metadata.ec2.internal', 'metadata.aws.internal', 'metadata.gcp.internal',
                  'metadata.openstack.internal', 'metadata.alibaba.internal', 'metadata.oracle.internal',
                  'metadata.oci.internal', 'metadata.compute.internal', 'imds.local', 'imds.internal',
                  'imds.corp', 'imds.lan', 'metadata2.google.internal',
                  // Audit32 L2: next service/device suffixes, router/NAS/No-IP-legacy DDNS + tunnel suffixes, metadata.google/metadata.<cloud>.com + metadata.openstack.org (CMS/brand final labels appwrite/pocketbase/directus/strapi/keystone/sanity/contentful/wordpress/drupal/joomla/magento/shopify/woocommerce/prestashop/opencart and SDK LAN .localdomain/home.arpa/.example/private IPs stay deliberate legal).
                  'ddnss.de', 'hopto.org', 'zapto.org', 'sytes.net', 'myftp.org', 'myvnc.com',
                  'dlinkddns.com', 'tplinkdns.com', 'asuscomm.com', 'mynetgear.com', 'synology.me',
                  'quickconnect.to', 'myqnapcloud.com', 'qnapcloud.com', 'wd2go.com',
                  'mycloud.com', 'ngrok.dev', 'netbird.cloud', 'zerotier.one', 'twingate.com',
                  'tailscale.com', 'tailscale.net', 'headscale.net', 'metadata.google',
                  'metadata.aliyun.com', 'metadata.alibabacloud.com', 'metadata.tencent.com',
                  'metadata.baidu.com', 'metadata.huawei.com', 'metadata.digitalocean.com',
                  'metadata.linode.com', 'metadata.vultr.com', 'metadata.hetzner.com',
                  'metadata.ovh.com', 'metadata.scaleway.com', 'metadata.upcloud.com',
                  'metadata.oraclecloud.com', 'metadata.ibm.com', 'metadata.sap.com',
                  'metadata.vmware.com', 'metadata.nutanix.com', 'metadata.openstack.org',
                  'ec2-metadata', 'ecs-metadata', 'task-metadata', 'container-metadata',
                  'metadata.ecs.internal', 'metadata.aks.internal', 'metadata.gke.internal',
                  'metadata.eks.internal', 'imds.azure.internal',
                  // Audit33 L2: next service/device suffixes, FreeDNS/No-IP-legacy/Dynu DDNS + tunnel suffixes (plex.direct incl. embedded-IP forms), metadata.<cloud>.com + metadata.aws/ec2/oci (CMS/brand final labels ghost/hugo/jekyll/gatsby/nextjs/nuxt/svelte/astro/eleventy/hexo/pelican/mkdocs/docusaurus/gitbook/mediawiki/dokuwiki/bookstack/outline/wikijs/xwiki/redmine/mantis/bugzilla/xiaomi/daikin/mitsubishi/panasonic/toshiba/sharp/hitachi/fujitsu/gree/midea/bosch/siemens/miele/electrolux/frigidaire/kenmore/haier/hisense, zoom/webex/whereby and SDK LAN .example lookalikes/private metadata IPs stay deliberate legal; example.com stays legal).
                  'crabdance.com', 'twilightparadox.com', 'theworkpc.com', 'serveftp.com',
                  'servegame.com', 'serveminecraft.net', 'serveblog.net', 'servecool.com',
                  'servebeer.com', 'dynns.com', 'dynns.org', 'dynns.net', 'tunnelto.dev',
                  'dataplicity.com', 'remote.it', 'balena-cloud.com', 'openziti.io',
                  'netfoundry.io', 'plex.direct', 'ddns.org', 'ddns.info', 'ddns.biz', 'ddns.us',
                  'ddns.eu', 'ddns.de', 'metadata.oci.oraclecloud.com', 'metadata.oracle.com',
                  'metadata.ibmcloud.com', 'metadata.bluemix.net', 'metadata.softlayer.com',
                  'metadata.rackspace.com', 'metadata.rackspacecloud.com', 'metadata.akamai.com',
                  'metadata.ovhcloud.com', 'metadata.exoscale.com', 'metadata.exoscale.ch',
                  'metadata.cloudscale.ch', 'metadata.infomaniak.com', 'metadata.hostinger.com',
                  'metadata.namecheap.com', 'metadata.godaddy.com', 'metadata.aws', 'metadata.ec2',
                  'metadata.oci',
                  // Audit34 L2: next service/device suffixes, DDNS/tunnel names, metadata.<cloud>.com + metadata.<svc>.{cloud,server,host,ad,dc,site}, localho.st embedded-IP (CMS/productivity + appliance final labels wordpress..smartsheet/whirlpool..youview, deliberate-legal public hosting run.app/vercel.app-class and SDK LAN names stay legal; example.com stays legal).
                  'instance-data.cloud', 'instance-data.server', 'instance-data.host',
                  'instance-data.ad', 'instance-data.dc', 'instance-data.site', 'imds.cloud',
                  'imds.server', 'imds.host', 'imds.ad', 'imds.dc', 'imds.site',
                  'compute-metadata.cloud', 'compute-metadata.server', 'compute-metadata.host',
                  'compute-metadata.ad', 'compute-metadata.dc', 'compute-metadata.site',
                  'instance-metadata.cloud', 'instance-metadata.server', 'instance-metadata.host',
                  'instance-metadata.ad', 'instance-metadata.dc', 'instance-metadata.site',
                  'cloud-metadata.cloud', 'cloud-metadata.server', 'cloud-metadata.host',
                  'cloud-metadata.ad', 'cloud-metadata.dc', 'cloud-metadata.site',
                  'metadata-service.cloud', 'metadata-service.server', 'metadata-service.host',
                  'metadata-service.ad', 'metadata-service.dc', 'metadata-service.site',
                  'dyndns-free.com', 'dyndns-mail.com', 'noip.me', 'dedyn.io', 'dynamic-dns.net',
                  'ddns.mobi', 'ddns.name', 'ddns.cc', 'ddns.tv', 'ddns.ws', 'dynu.biz',
                  'dynu.info', 'dynu.us', 'dynu.eu', 'dynu.de', 'dynu.ca', 'dynu.me', 'dynu.tv',
                  'dynu.ws', 'dynu.mobi', 'dynu.name', 'dynu.cc', 'devtunnels.ms', 'tunnels.dev',
                  'openvpn.net', 'openvpn.cloud', 'twingate.io', 'zscaler.net', 'zscaler.com',
                  'netskope.com', 'cloudflare-gateway.com', 'warp.plus', 'lndo.site', 'ddev.site',
                  'localho.st', 'metadata.contabo.com', 'metadata.ionos.com', 'metadata.civo.com',
                  'metadata.kamatera.com', 'metadata.hostwinds.com', 'metadata.greencloud.com',
                  'metadata.racknerd.com', 'metadata.buyvm.com', 'metadata.virmach.com',
                  'metadata.netcup.com', 'metadata.hosthatch.com', 'metadata.servarica.com',
                  'metadata.crunchbits.com', 'metadata.terrahost.com', 'metadata.clouvider.com',
                  'metadata.alexhost.com', 'metadata.flokinet.com', 'metadata.orangewebsite.com',
                  'metadata.gcp.cloud', 'metadata.gcp.server', 'metadata.gcp.host',
                  'metadata.gcp.ad', 'metadata.gcp.dc', 'metadata.gcp.site',
                  'metadata.google.cloud', 'metadata.google.server', 'metadata.google.host',
                  'metadata.google.ad', 'metadata.google.dc', 'metadata.google.site',
                  'metadata.aws.cloud', 'metadata.aws.server', 'metadata.aws.host',
                  'metadata.aws.ad', 'metadata.aws.dc', 'metadata.aws.site', 'metadata.ec2.cloud',
                  'metadata.ec2.server', 'metadata.ec2.host', 'metadata.ec2.ad', 'metadata.ec2.dc',
                  'metadata.ec2.site', 'metadata.azure.cloud', 'metadata.azure.server',
                  'metadata.azure.host', 'metadata.azure.ad', 'metadata.azure.dc',
                  'metadata.azure.site', 'metadata.oci.cloud', 'metadata.oci.server',
                  'metadata.oci.host', 'metadata.oci.ad', 'metadata.oci.dc', 'metadata.oci.site',
                  'metadata.oracle.cloud', 'metadata.oracle.server', 'metadata.oracle.host',
                  'metadata.oracle.ad', 'metadata.oracle.dc', 'metadata.oracle.site',
                  'metadata.ibm.cloud', 'metadata.ibm.server', 'metadata.ibm.host',
                  'metadata.ibm.ad', 'metadata.ibm.dc', 'metadata.ibm.site',
                  'metadata.alibaba.cloud', 'metadata.alibaba.server', 'metadata.alibaba.host',
                  'metadata.alibaba.ad', 'metadata.alibaba.dc', 'metadata.alibaba.site',
                  'metadata.aliyun.cloud', 'metadata.aliyun.server', 'metadata.aliyun.host',
                  'metadata.aliyun.ad', 'metadata.aliyun.dc', 'metadata.aliyun.site',
                  'metadata.tencent.cloud', 'metadata.tencent.server', 'metadata.tencent.host',
                  'metadata.tencent.ad', 'metadata.tencent.dc', 'metadata.tencent.site',
                  'metadata.baidu.cloud', 'metadata.baidu.server', 'metadata.baidu.host',
                  'metadata.baidu.ad', 'metadata.baidu.dc', 'metadata.baidu.site',
                  'metadata.volcengine.cloud', 'metadata.volcengine.server',
                  'metadata.volcengine.host', 'metadata.volcengine.ad', 'metadata.volcengine.dc',
                  'metadata.volcengine.site', 'metadata.huawei.cloud', 'metadata.huawei.server',
                  'metadata.huawei.host', 'metadata.huawei.ad', 'metadata.huawei.dc',
                  'metadata.huawei.site', 'metadata.openstack.cloud', 'metadata.openstack.server',
                  'metadata.openstack.host', 'metadata.openstack.ad', 'metadata.openstack.dc',
                  'metadata.openstack.site', 'metadata.kubernetes.cloud',
                  'metadata.kubernetes.server', 'metadata.kubernetes.host',
                  'metadata.kubernetes.ad', 'metadata.kubernetes.dc', 'metadata.kubernetes.site',
                  'metadata.k8s.cloud', 'metadata.k8s.server', 'metadata.k8s.host',
                  'metadata.k8s.ad', 'metadata.k8s.dc', 'metadata.k8s.site',
                  'metadata.docker.cloud', 'metadata.docker.server', 'metadata.docker.host',
                  'metadata.docker.ad', 'metadata.docker.dc', 'metadata.docker.site',
                  'metadata.consul.cloud', 'metadata.consul.server', 'metadata.consul.host',
                  'metadata.consul.ad', 'metadata.consul.dc', 'metadata.consul.site',
                  'metadata.vault.cloud', 'metadata.vault.server', 'metadata.vault.host',
                  'metadata.vault.ad', 'metadata.vault.dc', 'metadata.vault.site',
                  'metadata.nomad.cloud', 'metadata.nomad.server', 'metadata.nomad.host',
                  'metadata.nomad.ad', 'metadata.nomad.dc', 'metadata.nomad.site',
                  'metadata.etcd.cloud', 'metadata.etcd.server', 'metadata.etcd.host',
                  'metadata.etcd.ad', 'metadata.etcd.dc', 'metadata.etcd.site',
                  'metadata.zookeeper.cloud', 'metadata.zookeeper.server',
                  'metadata.zookeeper.host', 'metadata.zookeeper.ad', 'metadata.zookeeper.dc',
                  'metadata.zookeeper.site', 'metadata.kafka.cloud', 'metadata.kafka.server',
                  'metadata.kafka.host', 'metadata.kafka.ad', 'metadata.kafka.dc',
                  'metadata.kafka.site', 'metadata.redis.cloud', 'metadata.redis.server',
                  'metadata.redis.host', 'metadata.redis.ad', 'metadata.redis.dc',
                  'metadata.redis.site', 'metadata.mysql.cloud', 'metadata.mysql.server',
                  'metadata.mysql.host', 'metadata.mysql.ad', 'metadata.mysql.dc',
                  'metadata.mysql.site', 'metadata.postgres.cloud', 'metadata.postgres.server',
                  'metadata.postgres.host', 'metadata.postgres.ad', 'metadata.postgres.dc',
                  'metadata.postgres.site', 'metadata.mongodb.cloud', 'metadata.mongodb.server',
                  'metadata.mongodb.host', 'metadata.mongodb.ad', 'metadata.mongodb.dc',
                  'metadata.mongodb.site', 'metadata.elasticsearch.cloud',
                  'metadata.elasticsearch.server', 'metadata.elasticsearch.host',
                  'metadata.elasticsearch.ad', 'metadata.elasticsearch.dc',
                  // Audit35 L2 resolver/DDNS/metadata.
                  'metadata.alibaba.com', 'metadata.volcengine.com', 'metadata.openstack.com', 'metadata.kubernetes.com',
                  'metadata.docker.com', 'metadata.consul.com', 'metadata.vault.com', 'metadata.nomad.com',
                  'metadata.etcd.com', 'metadata.zookeeper.com', 'metadata.kafka.com', 'metadata.redis.com',
                  'metadata.mysql.com', 'metadata.postgres.com', 'metadata.mongodb.com', 'metadata.elasticsearch.com',
                  'metadata.gcp.com', 'metadata.aws.com', 'metadata.ec2.com', 'metadata.oci.com',
                  'metadata.k8s.com',
                  'freemyip.com', 'dynv6.com', 'ipv64.de', 'tunnelbroker.net',
                  'sixxs.net', 'gogo6.com', 'freenet6.net', 'teredo.net',
                  'miredo.net', 'isatap.net', 'inlets.dev', 'tailscale.io',
                  'netbird.com', 'headscale.io', 'wireguard.com', 'openvpn.com',
                  'pritunl.com', 'outline.com', 'shadowsocks.com', 'v2ray.com',
                  'xray.com', 'trojan.com', 'hysteria.com', 'tuic.com',
                  'clash.com', 'zerotier-one.com', 'duckdns.com', 'noip.org',
                  'noip.net', 'noip.biz', 'noip.info', 'noip.us',
                  'noip.eu', 'noip.de', 'noip.ca', 'dyndns.net',
                  'dyndns.eu', 'dyndns.de', 'dyndns.ca', 'dyndns.me',
                  'ddns.com', 'ddns.ca', 'dynu.io', 'dynu.co',
                  'changeip.info', 'changeip.biz', 'freeddns.com', 'freeddns.net',
                  'freeddns.info', 'dedyn.com', 'dedyn.net', 'dedyn.org',
                  'dynamic-dns.com', 'dynamic-dns.org', 'dynamic-dns.info', 'ngrok.com',
                  'ngrok.net', 'devtunnels.com', 'devtunnels.io', 'devtunnels.net',
                  'tunnels.com', 'tunnels.io', 'tunnels.net', 'localtunnel.com',
                  'localtunnel.io', 'serveo.com', 'serveo.io', 'pagekite.com',
                  'pagekite.io', 'expose.com', 'expose.io', 'bore.com',
                  'bore.io', 'inlets.com', 'inlets.io', 'frp.com',
                  'nps.com', 'metadata.digitalocean.cloud', 'metadata.digitalocean.server', 'metadata.linode.cloud',
                  'metadata.linode.server', 'metadata.akamai.cloud', 'metadata.akamai.server', 'metadata.vultr.cloud',
                  'metadata.vultr.server', 'metadata.hetzner.cloud', 'metadata.hetzner.server', 'metadata.ovh.cloud',
                  'metadata.ovh.server', 'metadata.scaleway.cloud', 'metadata.scaleway.server', 'metadata.upcloud.cloud',
                  'metadata.upcloud.server', 'metadata.contabo.cloud', 'metadata.contabo.server', 'metadata.ionos.cloud',
                  'metadata.ionos.server', 'metadata.civo.cloud', 'metadata.civo.server', 'metadata.kamatera.cloud',
                  'metadata.kamatera.server', 'metadata.hostwinds.cloud', 'metadata.hostwinds.server', 'metadata.greencloud.cloud',
                  'metadata.greencloud.server', 'metadata.racknerd.cloud', 'metadata.racknerd.server', 'metadata.buyvm.cloud',
                  'metadata.buyvm.server', 'metadata.virmach.cloud', 'metadata.virmach.server', 'metadata.netcup.cloud',
                  'metadata.netcup.server', 'metadata.hosthatch.cloud', 'metadata.hosthatch.server', 'metadata.servarica.cloud',
                  'metadata.servarica.server', 'metadata.crunchbits.cloud', 'metadata.crunchbits.server', 'metadata.terrahost.cloud',
                  'metadata.terrahost.server', 'metadata.clouvider.cloud', 'metadata.clouvider.server', 'metadata.alexhost.cloud',
                  'metadata.alexhost.server', 'metadata.flokinet.cloud', 'metadata.flokinet.server', 'metadata.orangewebsite.cloud',
                  'metadata.orangewebsite.server', 'metadata.gcp.intranet', 'metadata.gcp.network', 'metadata.gcp.domain',
                  'metadata.gcp.zone', 'metadata.gcp.region', 'metadata.gcp.az', 'metadata.gcp.vpc',
                  'metadata.gcp.vnet', 'metadata.gcp.subnet', 'metadata.gcp.cluster', 'metadata.gcp.node',
                  'metadata.gcp.instance', 'metadata.gcp.vm', 'metadata.gcp.hypervisor', 'metadata.google.intranet',
                  'metadata.google.network', 'metadata.google.domain', 'metadata.google.zone', 'metadata.google.region',
                  'metadata.google.az', 'metadata.google.vpc', 'metadata.google.vnet', 'metadata.google.subnet',
                  'metadata.google.cluster', 'metadata.google.node', 'metadata.google.instance', 'metadata.google.vm',
                  'metadata.google.hypervisor', 'metadata.aws.intranet', 'metadata.aws.network', 'metadata.aws.domain',
                  'metadata.aws.zone', 'metadata.aws.region', 'metadata.aws.az', 'metadata.aws.vpc',
                  'metadata.aws.vnet', 'metadata.aws.subnet', 'metadata.aws.cluster', 'metadata.aws.node',
                  'metadata.aws.instance', 'metadata.aws.vm', 'metadata.aws.hypervisor', 'metadata.ec2.intranet',
                  'metadata.ec2.network', 'metadata.ec2.domain', 'metadata.ec2.zone', 'metadata.ec2.region',
                  'metadata.ec2.az', 'metadata.ec2.vpc', 'metadata.ec2.vnet', 'metadata.ec2.subnet',
                  'metadata.ec2.cluster', 'metadata.ec2.node', 'metadata.ec2.instance', 'metadata.ec2.vm',
                  'metadata.ec2.hypervisor', 'metadata.azure.intranet', 'metadata.azure.network', 'metadata.azure.domain',
                  'metadata.azure.zone', 'metadata.azure.region', 'metadata.azure.az', 'metadata.azure.vpc',
                  'metadata.azure.vnet', 'metadata.azure.subnet', 'metadata.azure.cluster', 'metadata.azure.node',
                  'metadata.azure.instance', 'metadata.azure.vm', 'metadata.azure.hypervisor', 'metadata.oci.intranet',
                  'metadata.oci.network', 'metadata.oci.domain', 'metadata.oci.zone', 'metadata.oci.region',
                  'metadata.oci.az', 'metadata.oci.vpc', 'metadata.oci.vnet', 'metadata.oci.subnet',
                  'metadata.oci.cluster', 'metadata.oci.node', 'metadata.oci.instance', 'metadata.oci.vm',
                  'metadata.oci.hypervisor', 'metadata.oracle.intranet', 'metadata.oracle.network', 'metadata.oracle.domain',
                  'metadata.oracle.zone', 'metadata.oracle.region', 'metadata.oracle.az', 'metadata.oracle.vpc',
                  'metadata.oracle.vnet', 'metadata.oracle.subnet', 'metadata.oracle.cluster', 'metadata.oracle.node',
                  'metadata.oracle.instance', 'metadata.oracle.vm', 'metadata.oracle.hypervisor', 'metadata.ibm.intranet',
                  'metadata.ibm.network', 'metadata.ibm.domain', 'metadata.ibm.zone', 'metadata.ibm.region',
                  'metadata.ibm.az', 'metadata.ibm.vpc', 'metadata.ibm.vnet', 'metadata.ibm.subnet',
                  'metadata.ibm.cluster', 'metadata.ibm.node', 'metadata.ibm.instance', 'metadata.ibm.vm',
                  'metadata.ibm.hypervisor', 'metadata.alibaba.intranet', 'metadata.alibaba.network', 'metadata.alibaba.domain',
                  'metadata.alibaba.zone', 'metadata.alibaba.region', 'metadata.alibaba.az', 'metadata.alibaba.vpc',
                  'metadata.alibaba.vnet', 'metadata.alibaba.subnet', 'metadata.alibaba.cluster', 'metadata.alibaba.node',
                  'metadata.alibaba.instance', 'metadata.alibaba.vm', 'metadata.alibaba.hypervisor', 'metadata.aliyun.intranet',
                  'metadata.aliyun.network', 'metadata.aliyun.domain', 'metadata.aliyun.zone', 'metadata.aliyun.region',
                  'metadata.aliyun.az', 'metadata.aliyun.vpc', 'metadata.aliyun.vnet', 'metadata.aliyun.subnet',
                  'metadata.aliyun.cluster', 'metadata.aliyun.node', 'metadata.aliyun.instance', 'metadata.aliyun.vm',
                  'metadata.aliyun.hypervisor', 'metadata.tencent.intranet', 'metadata.tencent.network', 'metadata.tencent.domain',
                  'metadata.tencent.zone', 'metadata.tencent.region', 'metadata.tencent.az', 'metadata.tencent.vpc',
                  'metadata.tencent.vnet', 'metadata.tencent.subnet', 'metadata.tencent.cluster', 'metadata.tencent.node',
                  'metadata.tencent.instance', 'metadata.tencent.vm', 'metadata.tencent.hypervisor', 'metadata.baidu.intranet',
                  'metadata.baidu.network', 'metadata.baidu.domain', 'metadata.baidu.zone', 'metadata.baidu.region',
                  'metadata.baidu.az', 'metadata.baidu.vpc', 'metadata.baidu.vnet', 'metadata.baidu.subnet',
                  'metadata.baidu.cluster', 'metadata.baidu.node', 'metadata.baidu.instance', 'metadata.baidu.vm',
                  'metadata.baidu.hypervisor', 'metadata.volcengine.intranet', 'metadata.volcengine.network', 'metadata.volcengine.domain',
                  'metadata.volcengine.zone', 'metadata.volcengine.region', 'metadata.volcengine.az', 'metadata.volcengine.vpc',
                  'metadata.volcengine.vnet', 'metadata.volcengine.subnet', 'metadata.volcengine.cluster', 'metadata.volcengine.node',
                  'metadata.volcengine.instance', 'metadata.volcengine.vm', 'metadata.volcengine.hypervisor', 'metadata.huawei.intranet',
                  'metadata.huawei.network', 'metadata.huawei.domain', 'metadata.huawei.zone', 'metadata.huawei.region',
                  'metadata.huawei.az', 'metadata.huawei.vpc', 'metadata.huawei.vnet', 'metadata.huawei.subnet',
                  'metadata.huawei.cluster', 'metadata.huawei.node', 'metadata.huawei.instance', 'metadata.huawei.vm',
                  'metadata.huawei.hypervisor', 'metadata.openstack.intranet', 'metadata.openstack.network', 'metadata.openstack.domain',
                  'metadata.openstack.zone', 'metadata.openstack.region', 'metadata.openstack.az', 'metadata.openstack.vpc',
                  'metadata.openstack.vnet', 'metadata.openstack.subnet', 'metadata.openstack.cluster', 'metadata.openstack.node',
                  'metadata.openstack.instance', 'metadata.openstack.vm', 'metadata.openstack.hypervisor', 'metadata.kubernetes.intranet',
                  'metadata.kubernetes.network', 'metadata.kubernetes.domain', 'metadata.kubernetes.zone', 'metadata.kubernetes.region',
                  'metadata.kubernetes.az', 'metadata.kubernetes.vpc', 'metadata.kubernetes.vnet', 'metadata.kubernetes.subnet',
                  'metadata.kubernetes.cluster', 'metadata.kubernetes.node', 'metadata.kubernetes.instance', 'metadata.kubernetes.vm',
                  'metadata.kubernetes.hypervisor', 'metadata.k8s.intranet', 'metadata.k8s.network', 'metadata.k8s.domain',
                  'metadata.k8s.zone', 'metadata.k8s.region', 'metadata.k8s.az', 'metadata.k8s.vpc',
                  'metadata.k8s.vnet', 'metadata.k8s.subnet', 'metadata.k8s.cluster', 'metadata.k8s.node',
                  'metadata.k8s.instance', 'metadata.k8s.vm', 'metadata.k8s.hypervisor', 'metadata.docker.intranet',
                  'metadata.docker.network', 'metadata.docker.domain', 'metadata.docker.zone', 'metadata.docker.region',
                  'metadata.docker.az', 'metadata.docker.vpc', 'metadata.docker.vnet', 'metadata.docker.subnet',
                  'metadata.docker.cluster', 'metadata.docker.node', 'metadata.docker.instance', 'metadata.docker.vm',
                  'metadata.docker.hypervisor', 'metadata.consul.intranet', 'metadata.consul.network', 'metadata.consul.domain',
                  'metadata.consul.zone', 'metadata.consul.region', 'metadata.consul.az', 'metadata.consul.vpc',
                  'metadata.consul.vnet', 'metadata.consul.subnet', 'metadata.consul.cluster', 'metadata.consul.node',
                  'metadata.consul.instance', 'metadata.consul.vm', 'metadata.consul.hypervisor', 'metadata.vault.intranet',
                  'metadata.vault.network', 'metadata.vault.domain', 'metadata.vault.zone', 'metadata.vault.region',
                  'metadata.vault.az', 'metadata.vault.vpc', 'metadata.vault.vnet', 'metadata.vault.subnet',
                  'metadata.vault.cluster', 'metadata.vault.node', 'metadata.vault.instance', 'metadata.vault.vm',
                  'metadata.vault.hypervisor', 'metadata.nomad.intranet', 'metadata.nomad.network', 'metadata.nomad.domain',
                  'metadata.nomad.zone', 'metadata.nomad.region', 'metadata.nomad.az', 'metadata.nomad.vpc',
                  'metadata.nomad.vnet', 'metadata.nomad.subnet', 'metadata.nomad.cluster', 'metadata.nomad.node',
                  'metadata.nomad.instance', 'metadata.nomad.vm', 'metadata.nomad.hypervisor', 'metadata.etcd.intranet',
                  'metadata.etcd.network', 'metadata.etcd.domain', 'metadata.etcd.zone', 'metadata.etcd.region',
                  'metadata.etcd.az', 'metadata.etcd.vpc', 'metadata.etcd.vnet', 'metadata.etcd.subnet',
                  'metadata.etcd.cluster', 'metadata.etcd.node', 'metadata.etcd.instance', 'metadata.etcd.vm',
                  'metadata.etcd.hypervisor', 'metadata.zookeeper.intranet', 'metadata.zookeeper.network', 'metadata.zookeeper.domain',
                  'metadata.zookeeper.zone', 'metadata.zookeeper.region', 'metadata.zookeeper.az', 'metadata.zookeeper.vpc',
                  'metadata.zookeeper.vnet', 'metadata.zookeeper.subnet', 'metadata.zookeeper.cluster', 'metadata.zookeeper.node',
                  'metadata.zookeeper.instance', 'metadata.zookeeper.vm', 'metadata.zookeeper.hypervisor', 'metadata.kafka.intranet',
                  'metadata.kafka.network', 'metadata.kafka.domain', 'metadata.kafka.zone', 'metadata.kafka.region',
                  'metadata.kafka.az', 'metadata.kafka.vpc', 'metadata.kafka.vnet', 'metadata.kafka.subnet',
                  'metadata.kafka.cluster', 'metadata.kafka.node', 'metadata.kafka.instance', 'metadata.kafka.vm',
                  'metadata.kafka.hypervisor', 'metadata.redis.intranet', 'metadata.redis.network', 'metadata.redis.domain',
                  'metadata.redis.zone', 'metadata.redis.region', 'metadata.redis.az', 'metadata.redis.vpc',
                  'metadata.redis.vnet', 'metadata.redis.subnet', 'metadata.redis.cluster', 'metadata.redis.node',
                  'metadata.redis.instance', 'metadata.redis.vm', 'metadata.redis.hypervisor', 'metadata.mysql.intranet',
                  'metadata.mysql.network', 'metadata.mysql.domain', 'metadata.mysql.zone', 'metadata.mysql.region',
                  'metadata.mysql.az', 'metadata.mysql.vpc', 'metadata.mysql.vnet', 'metadata.mysql.subnet',
                  'metadata.mysql.cluster', 'metadata.mysql.node', 'metadata.mysql.instance', 'metadata.mysql.vm',
                  'metadata.mysql.hypervisor', 'metadata.postgres.intranet', 'metadata.postgres.network', 'metadata.postgres.domain',
                  'metadata.postgres.zone', 'metadata.postgres.region', 'metadata.postgres.az', 'metadata.postgres.vpc',
                  'metadata.postgres.vnet', 'metadata.postgres.subnet', 'metadata.postgres.cluster', 'metadata.postgres.node',
                  'metadata.postgres.instance', 'metadata.postgres.vm', 'metadata.postgres.hypervisor', 'metadata.mongodb.intranet',
                  'metadata.mongodb.network', 'metadata.mongodb.domain', 'metadata.mongodb.zone', 'metadata.mongodb.region',
                  'metadata.mongodb.az', 'metadata.mongodb.vpc', 'metadata.mongodb.vnet', 'metadata.mongodb.subnet',
                  'metadata.mongodb.cluster', 'metadata.mongodb.node', 'metadata.mongodb.instance', 'metadata.mongodb.vm',
                  'metadata.mongodb.hypervisor', 'metadata.elasticsearch.intranet', 'metadata.elasticsearch.network', 'metadata.elasticsearch.domain',
                  'metadata.elasticsearch.zone', 'metadata.elasticsearch.region', 'metadata.elasticsearch.az', 'metadata.elasticsearch.vpc',
                  'metadata.elasticsearch.vnet', 'metadata.elasticsearch.subnet', 'metadata.elasticsearch.cluster', 'metadata.elasticsearch.node',
                  'metadata.elasticsearch.instance', 'metadata.elasticsearch.vm', 'metadata.elasticsearch.hypervisor', 'instance-data.intranet',
                  'instance-data.network', 'instance-data.domain', 'instance-data.zone', 'instance-data.region',
                  'instance-data.az', 'instance-data.vpc', 'instance-data.vnet', 'instance-data.subnet',
                  'instance-data.cluster', 'instance-data.node', 'instance-data.instance', 'instance-data.vm',
                  'instance-data.hypervisor', 'imds.intranet', 'imds.network', 'imds.domain',
                  'imds.zone', 'imds.region', 'imds.az', 'imds.vpc',
                  'imds.vnet', 'imds.subnet', 'imds.cluster', 'imds.node',
                  'imds.instance', 'imds.vm', 'imds.hypervisor', 'compute-metadata.intranet',
                  'compute-metadata.network', 'compute-metadata.domain', 'compute-metadata.zone', 'compute-metadata.region',
                  'compute-metadata.az', 'compute-metadata.vpc', 'compute-metadata.vnet', 'compute-metadata.subnet',
                  'compute-metadata.cluster', 'compute-metadata.node', 'compute-metadata.instance', 'compute-metadata.vm',
                  'compute-metadata.hypervisor', 'instance-metadata.intranet', 'instance-metadata.network', 'instance-metadata.domain',
                  'instance-metadata.zone', 'instance-metadata.region', 'instance-metadata.az', 'instance-metadata.vpc',
                  'instance-metadata.vnet', 'instance-metadata.subnet', 'instance-metadata.cluster', 'instance-metadata.node',
                  'instance-metadata.instance', 'instance-metadata.vm', 'instance-metadata.hypervisor', 'cloud-metadata.intranet',
                  'cloud-metadata.network', 'cloud-metadata.domain', 'cloud-metadata.zone', 'cloud-metadata.region',
                  'cloud-metadata.az', 'cloud-metadata.vpc', 'cloud-metadata.vnet', 'cloud-metadata.subnet',
                  'cloud-metadata.cluster', 'cloud-metadata.node', 'cloud-metadata.instance', 'cloud-metadata.vm',
                  'cloud-metadata.hypervisor', 'metadata-service.intranet', 'metadata-service.network', 'metadata-service.domain',
                  'metadata-service.zone', 'metadata-service.region', 'metadata-service.az', 'metadata-service.vpc',
                  'metadata-service.vnet', 'metadata-service.subnet', 'metadata-service.cluster', 'metadata-service.node',
                  'metadata-service.instance', 'metadata-service.vm', 'metadata-service.hypervisor',
                  'metadata.elasticsearch.site',
                  // Audit36 L2 resolver/DDNS/metadata + fritz.box.
                  'no-ip.us', 'no-ip.eu', 'no-ip.de', 'no-ip.ca', 'no-ip.me', 'no-ip.tv',
                  'feste-ip.net', 'spdns.de', 'goip.de', 'selfhost.de', 'twodns.de',
                  'ddns-home.de', 'myfritz.net', 'banyan.com', 'perimeter81.com',
                  'catonetworks.com', 'aryaka.com', 'cradlepoint.com', 'peplink.com',
                  'teltonika.com', 'digi.com', 'lantronix.com', 'moxa.com', 'advantech.com',
                  'siemens.com', 'rockwell.com', 'schneider.com', 'abb.com', 'duckdns.net',
                  'localtunnel.net', 'pagekite.net', 'inlets.net', 'frp.io', 'nps.io',
                  'devtunnels.dev', 'lhr.life', 'netmaker.io', 'nebula.io', 'defined.net',
                  'firezone.dev', 'wireguard.io', 'openvpn.io', 'pritunl.io', 'outline.io',
                  'shadowsocks.io', 'v2ray.io', 'fritz.box', 'metadata.hostinger.com',
                  'metadata.hostinger.cloud', 'metadata.hostinger.server',
                  'metadata.bluehost.com', 'metadata.bluehost.cloud',
                  'metadata.bluehost.server', 'metadata.godaddy.com', 'metadata.godaddy.cloud',
                  'metadata.godaddy.server', 'metadata.namecheap.com',
                  'metadata.namecheap.cloud', 'metadata.namecheap.server',
                  'metadata.dreamhost.com', 'metadata.dreamhost.cloud',
                  'metadata.dreamhost.server', 'metadata.siteground.com',
                  'metadata.siteground.cloud', 'metadata.siteground.server',
                  'metadata.a2hosting.com', 'metadata.a2hosting.cloud',
                  'metadata.a2hosting.server', 'metadata.inmotion.com',
                  'metadata.inmotion.cloud', 'metadata.inmotion.server',
                  'metadata.greengeeks.com', 'metadata.greengeeks.cloud',
                  'metadata.greengeeks.server', 'metadata.hostgator.com',
                  'metadata.hostgator.cloud', 'metadata.hostgator.server',
                  'metadata.liquidweb.com', 'metadata.liquidweb.cloud',
                  'metadata.liquidweb.server', 'metadata.wpengine.com',
                  'metadata.wpengine.cloud', 'metadata.wpengine.server', 'metadata.kinsta.com',
                  'metadata.kinsta.cloud', 'metadata.kinsta.server', 'metadata.pantheon.com',
                  'metadata.pantheon.cloud', 'metadata.pantheon.server',
                  'metadata.platformsh.com', 'metadata.platformsh.cloud',
                  'metadata.platformsh.server', 'metadata.acquia.com', 'metadata.acquia.cloud',
                  'metadata.acquia.server', 'metadata.heroku.com', 'metadata.heroku.cloud',
                  'metadata.heroku.server', 'metadata.render.com', 'metadata.render.cloud',
                  'metadata.render.server', 'metadata.railway.com', 'metadata.railway.cloud',
                  'metadata.railway.server', 'metadata.flyio.com', 'metadata.flyio.cloud',
                  'metadata.flyio.server', 'metadata.deno.com', 'metadata.deno.cloud',
                  'metadata.deno.server', 'metadata.netlify.com', 'metadata.netlify.cloud',
                  'metadata.netlify.server', 'metadata.vercel.com', 'metadata.vercel.cloud',
                  'metadata.vercel.server', 'metadata.surge.com', 'metadata.surge.cloud',
                  'metadata.surge.server', 'metadata.firebase.com', 'metadata.firebase.cloud',
                  'metadata.firebase.server', 'metadata.supabase.com',
                  'metadata.supabase.cloud', 'metadata.supabase.server',
                  'metadata.planetscale.com', 'metadata.planetscale.cloud',
                  'metadata.planetscale.server', 'metadata.neon.com', 'metadata.neon.cloud',
                  'metadata.neon.server', 'metadata.turso.com', 'metadata.turso.cloud',
                  'metadata.turso.server', 'metadata.upstash.com', 'metadata.upstash.cloud',
                  'metadata.upstash.server', 'metadata.cockroach.com',
                  'metadata.cockroach.cloud', 'metadata.cockroach.server',
                  'metadata.yugabyte.com', 'metadata.yugabyte.cloud',
                  'metadata.yugabyte.server', 'metadata.tidb.com', 'metadata.tidb.cloud',
                  'metadata.tidb.server', 'metadata.singlestore.com',
                  'metadata.singlestore.cloud', 'metadata.singlestore.server',
                  'metadata.snowflake.com', 'metadata.snowflake.cloud',
                  'metadata.snowflake.server', 'metadata.databricks.com',
                  'metadata.databricks.cloud', 'metadata.databricks.server',
                  'metadata.confluent.com', 'metadata.confluent.cloud',
                  'metadata.confluent.server', 'metadata.aiven.com', 'metadata.aiven.cloud',
                  'metadata.aiven.server', 'metadata.instaclustr.com',
                  'metadata.instaclustr.cloud', 'metadata.instaclustr.server',
                  'metadata.atlas.com', 'metadata.atlas.cloud', 'metadata.atlas.server',
                  'metadata.cosmos.com', 'metadata.cosmos.cloud', 'metadata.cosmos.server',
                  'metadata.dynamodb.com', 'metadata.dynamodb.cloud',
                  'metadata.dynamodb.server', 'metadata.firestore.com',
                  'metadata.firestore.cloud', 'metadata.firestore.server',
                  'metadata.spanner.com', 'metadata.spanner.cloud', 'metadata.spanner.server',
                  'metadata.bigtable.com', 'metadata.bigtable.cloud',
                  'metadata.bigtable.server', 'metadata.aurora.com', 'metadata.aurora.cloud',
                  'metadata.aurora.server', 'metadata.rds.com', 'metadata.rds.cloud',
                  'metadata.rds.server', 'metadata.elasticache.com',
                  'metadata.elasticache.cloud', 'metadata.elasticache.server',
                  'metadata.memorystore.com', 'metadata.memorystore.cloud',
                  'metadata.memorystore.server', 'metadata.valkey.com',
                  'metadata.valkey.cloud', 'metadata.valkey.server', 'metadata.dragonfly.com',
                  'metadata.dragonfly.cloud', 'metadata.dragonfly.server',
                  'metadata.keydb.com', 'metadata.keydb.cloud', 'metadata.keydb.server',
                  'metadata.garnet.com', 'metadata.garnet.cloud', 'metadata.garnet.server',
                  'metadata.memcached.com', 'metadata.memcached.cloud',
                  'metadata.memcached.server', 'metadata.hazelcast.com',
                  'metadata.hazelcast.cloud', 'metadata.hazelcast.server',
                  'metadata.ignite.com', 'metadata.ignite.cloud', 'metadata.ignite.server',
                  'metadata.gridgain.com', 'metadata.gridgain.cloud',
                  'metadata.gridgain.server', 'metadata.coherence.com',
                  'metadata.coherence.cloud', 'metadata.coherence.server',
                  'metadata.infinispan.com', 'metadata.infinispan.cloud',
                  'metadata.infinispan.server',
                  ] as $name) {
            if ($dns === $name
                || str_ends_with($dns, '.' . $name)) {
                return true;
            }
        }
        foreach (['.sslip.io', '.nip.io', '.xip.io'] as $suffix) {
            if (!str_ends_with($dns, $suffix)) {
                continue;
            }
            // Audit30 L2: suffix-label spellings
            // (127.0.0.1.app.sslip.io,
            // 127-0-0-1-app.sslip.io).
            $tokens = preg_split(
                '/[.-]/', substr($dns, 0, -strlen($suffix)));
            $numeric = static fn ($part) =>
                preg_match('/^(?:0x[0-9a-f]+|[0-9]+)$/', $part) === 1;
            $runs = [];
            $current = [];
            foreach ($tokens as $token) {
                if ($numeric($token)) {
                    $current[] = $token;
                } elseif ($current !== []) {
                    $runs[] = $current;
                    $current = [];
                }
            }
            if ($current !== []) {
                $runs[] = $current;
            }
            $run = [];
            for ($i = count($runs) - 1; $i >= 0; $i--) {
                $candidate = $runs[$i];
                if (($i === count($runs) - 1 && $tokens !== []
                        && $numeric($tokens[count($tokens) - 1]))
                    || count($candidate) >= 2
                    || str_starts_with($candidate[0], '0x')
                    || strlen($candidate[0]) >= 7) {
                    $run = $candidate;
                    break;
                }
            }
            if ($run === []) {
                // Audit32 L2: bare wildcard-DNS, no numeric token.
                return $runs === [];
            }
            $run = array_slice($run, -4);
            $values = [];
            foreach ($run as $part) {
                if (str_starts_with($part, '0x')) {
                    $values[] = hexdec(substr($part, 2));
                } elseif (strlen($part) > 1 && $part[0] === '0'
                    && strpos($part, '8') === false
                    && strpos($part, '9') === false) {
                    $values[] = octdec($part);
                } else {
                    $values[] = (int) $part;
                }
            }
            $limits = [[4294967295], [255, 16777215],
                       [255, 255, 65535],
                       [255, 255, 255, 255]][count($values) - 1];
            foreach ($values as $i => $value) {
                if ($value > $limits[$i]) {
                    return true;
                }
            }
            $packed = count($values) === 1 ? $values[0]
                : (count($values) === 2
                    ? ($values[0] << 24) | $values[1]
                    : (count($values) === 3
                        ? ($values[0] << 24) | ($values[1] << 16)
                            | $values[2]
                        : ($values[0] << 24) | ($values[1] << 16)
                            | ($values[2] << 8) | $values[3]));
            $a = $packed >> 24;
            $b = ($packed >> 16) & 255;
            $c = ($packed >> 8) & 255;
            return $a === 0 || $a === 10 || $a === 127
                || $a >= 240
                || ($a === 100 && $b >= 64 && $b <= 127)
                || ($a === 169 && $b === 254)
                || ($a === 172 && $b >= 16 && $b <= 31)
                || ($a === 192 && ($b === 168
                    || ($b === 0 && ($c === 0 || $c === 2))
                    || ($b === 88 && $c === 99)))
                || ($a === 198 && ($b === 18 || $b === 19
                    || ($b === 51 && $c === 100)))
                || ($a === 203 && $b === 0 && $c === 113);
        }
        return false;
    }

    private static function validateBaseUrl(string $raw): array
    {
        $bad = static function (): ValidationError {
            return new ValidationError(
                'base_url http(s)://host[:port] hona chahiye, bina '
                . 'userinfo, path, query ya fragment ke'
            );
        };
        // Audit25 platform L7: backslash refuses
        // explicitly, like JS/Python/Ruby.
        if ($raw === ''
            || strpos($raw, '?') !== false
            || strpos($raw, '#') !== false
            || strpos($raw, '\\') !== false
            || preg_match('/[\x00-\x20\x7F]/', $raw) === 1
        ) {
            throw $bad();
        }
        // Audit22 platform M3: refuse a typed IDN/deviation
        // host. This SDK has no vetted IDNA2008 in its
        // dependency-free contract, and a unicode host kept
        // verbatim may be IDNA2003-mapped by the transport to
        // a different domain than configured, so credentials/
        // API key would go to its owner. Judge the raw
        // authority (parsers may normalise first); legit ASCII
        // and xn-- punycode hosts work, write the xn-- form
        // for IDN.
        $schemeEnd = strpos($raw, '://');
        if ($schemeEnd !== false) {
            $authority = explode('/', substr($raw, $schemeEnd + 3))[0];
            $userAt = strrpos($authority, '@');
            if ($userAt !== false) {
                $authority = substr($authority, $userAt + 1);
            }
            if (str_starts_with($authority, '[')) {
                $end = strpos($authority, ']');
                $rawHost = $end === false
                    ? $authority
                    : substr($authority, 1, $end - 1);
            } else {
                $rawHost = explode(':', $authority)[0];
            }
            if (preg_match('/[^\x00-\x7F%]/', $rawHost) === 1) {
                throw new ValidationError(
                    'base_url host ka punycode (xn--) roop likho; '
                    . 'typed IDN/deviation spelling dusre domain '
                    . 'par ja sakti hai'
                );
            }
        }
        $parts = parse_url($raw);
        if ($parts === false
            || !isset($parts['scheme'], $parts['host'])
            || isset($parts['user']) || isset($parts['pass'])
            || isset($parts['query']) || isset($parts['fragment'])
            || (isset($parts['path'])
                && $parts['path'] !== '' && $parts['path'] !== '/')
        ) {
            throw $bad();
        }
        $scheme = strtolower($parts['scheme']);
        if (!in_array($scheme, ['http', 'https'], true)
            || $parts['host'] === ''
        ) {
            throw $bad();
        }
        $port = $parts['port'] ?? null;
        if ($port !== null && ($port < 1 || $port > 65535)) {
            throw $bad();
        }
        $host = trim($parts['host'], '[]');
        // Fuzz round 37 (Task 532): bound the DNS name (total
        // <=253, label 1..63, no leading/trailing hyphen).
        // IPv6 literals (colon) are not DNS names; skip them.
        if (strpos($host, ':') === false) {
            // Audit25 platform L7: strip ONE trailing dot
            // only -- rtrim($host, '.') accepted
            // example.com.. (empty label) where JS/Python
            // refuse; the empty label now refuses below.
            $dns = str_ends_with($host, '.')
                ? substr($host, 0, -1) : $host;
            if (strlen($dns) > 253) {
                throw $bad();
            }
            $labels = explode('.', $dns);
            // Audit25 L7: numeric final label is not a DNS
            // TLD (example.123; JS refuses it). A valid
            // IPv4 literal stays legal.
            $isIpv4 = count($labels) === 4;
            if ($isIpv4) {
                foreach ($labels as $octet) {
                    if (!ctype_digit($octet)
                        || (int) $octet > 255) {
                        $isIpv4 = false;
                        break;
                    }
                }
            }
            // Audit26 platform L3: hex-numeric final
            // label (example.0x7f) and alternative-root
            // suffixes refuse too, like webhooks.
            $lastLabel = strtolower(
                $labels[count($labels) - 1]);
            // Audit27 platform L2: next alternative
            // roots, binary/octal/scientific/plus final
            // labels, and non-canonical IPv4 spellings
            // (leading-zero octets).
            $isIpv4 = $isIpv4 && !array_filter($labels,
                fn ($o) => strlen($o) > 1 && $o[0] === '0');
            if (!$isIpv4
                && (preg_match('/^(?:0x[0-9a-f]*|0b[01]*|0o[0-7]*|00x[0-9a-f]+|\+[0-9]+|[0-9]+(?:e[+-]?[0-9]*)?)$/i',
                        $lastLabel) === 1
                    || in_array($lastLabel,
                        ['gnu', 'zkey', 'bazar', 'coin',
                         'emc', 'lib', 'ncp', 'root',
                         'tor', 'freenet', 'ipfs', 'p2p', 'web3', 'nft', 'x', 'dao', 'blockchain', 'bitcoin', 'sol', 'hns', 'kred', 'luxe', 'bbs', 'chan', 'cyb', 'epic', 'fur', 'geek', 'gopher', 'indy', 'libre', 'micro', 'neo', 'null', 'o', 'oss', 'oz', 'parody', 'pirate', 'ti', 'uu', 'ku', 'te', 'velo', 'dns', 'glue', 'onion-service', 'hidden-service', 'i2p-service', 'garlic', 'meshnet', 'yggdrasil', 'cjdns', 'hyperboria', 'dn42', 'chaosnet', 'uucp', 'bitnet',
                         // Audit28 L2 next roots/services.
                         'mesh', 'ygg', 'chaos', 'earn', 'pod', 'node', 'namespace', 'cluster', 'svc', 'k8s', 'kubernetes', 'mesos', 'nomad', 'vault', 'etcd', 'zookeeper', 'rabbitmq', 'kafka', 'redis', 'postgres', 'mysql', 'mongo', 'elasticsearch',
                         // Audit29 L2 next roots/services (.ar/.box stay legal).
                         'avax', 'bnb', 'matic', 'polygon', 'arb', 'base', 'sui', 'apt', 'near',
                         'dot', 'ksm', 'atom', 'osmo', 'inj', 'sei', 'tia', 'hbar', 'algo', 'xtz',
                         'tezos', 'flow', 'icp', 'kas', 'ton', 'trx', 'xrp', 'doge', 'ltc', 'bch',
                         'zec', 'xmr', 'dash', 'fil', 'storj', 'sia', 'lokinet', 'loki', 'snode',
                         'oxen', 'hyphanet', 'retroshare', 'tribler', 'ipns', 'libp2p',
                         'multiaddr', 'peer', 'dweb', 'dat', 'hyper', 'ssb', 'scuttlebutt',
                         'nostr', 'npub', 'relay', 'matrix', 'mastodon', 'fediverse',
                         'activitypub', 'atproto', 'bsky', 'bluesky', 'deployment', 'ingress',
                         'endpoint', 'configmap', 'statefulset', 'daemonset', 'replicaset',
                         'cronjob', 'container', 'sidecar', 'istio', 'envoy', 'linkerd',
                         'memcached', 'nats', 'pulsar', 'activemq', 'artemis', 'cassandra',
                         'scylla', 'couchdb', 'couchbase', 'neo4j', 'arangodb', 'influxdb',
                         'clickhouse', 'duckdb', 'sqlite', 'mariadb', 'percona', 'oracle',
                         'sqlserver', 'mssql', 'db2', 'sybase', 'informix', 'firebird', 'telekom',
                         'vodafone', 'airtel', 'jio', 'bsnl', 'tplink', 'dlink', 'netgear', 'asus',
                         'linksys', 'zyxel', 'mikrotik', 'ubiquiti', 'unifi', 'openwrt', 'pfsense',
                         'opnsense', 'synology', 'qnap', 'mycloud', 'seagate', 'buffalo', 'drobo',
                         // Audit30 L2 next roots/services
                         // (real/public .sky/.ee/.orange/
                         // .site/.vet/.sc/.aws/.sites/.etc/
                         // .ad/.three/.o2/.tim/.act/.den/
                         // .dc/.exchange/.mail/.fly/
                         // .render/.pages stay legal).
                         'anon', 'darknet', 'deepweb', 'gnunet', 'handshake', 'ens', 'unstoppable', 'ada',
                         'xlm', 'op', 'lens', 'farcaster', 'warpcast', 'lemmy', 'kbin', 'misskey',
                         'pleroma', 'akkoma', 'pixelfed', 'peertube', 'writefreely', 'bookwyrm', 'funkwhale', 'owncast',
                         'jitsi', 'nextcloud', 'owncloud', 'seafile', 'syncthing', 'resilio', 'opensearch', 'solr',
                         'sphinx', 'manticore', 'typesense', 'meilisearch', 'algolia', 'pinecone', 'weaviate', 'qdrant',
                         'milvus', 'chroma', 'lancedb', 'cockroach', 'cockroachdb', 'yugabyte', 'tidb', 'vitess',
                         'planetscale', 'neon', 'supabase', 'firebase', 'firestore', 'dynamodb', 'cosmosdb', 'spanner',
                         'bigtable', 'timescale', 'questdb', 'druid', 'pinot', 'kudu', 'hbase', 'accumulo',
                         'janusgraph', 'tigergraph', 'memgraph', 'falkordb', 'surrealdb', 'edgedb', 'gel', 'prisma',
                         'drizzle', 'hasura', 'postgraphile', 'graphql', 'grpc', 'thrift', 'avro', 'protobuf',
                         'zeromq', 'zmq', 'mqtt', 'amqp', 'stomp', 'xmpp', 'sip', 'webrtc',
                         'rtsp', 'rtmp', 'fritz', 'fritzbox', 'speedport', 'easybox', 'connectbox', 'homehub',
                         'superhub', 'virginmedia', 'talktalk', 'plusnet', 'freebox', 'livebox', 'bbox', 'sfr',
                         'movistar', 'windtre', 'fastweb', 'hathway', 'excitel', 'tikona', 'gtpl', 'spectra',
                         'airtelxstream', 'jiogigafiber', 'bsnlftth', 'mtnl', 'railwire', 'alliance', 'wishnet', 'meghbela',
                         'siti', 'fastway', 'intra', 'office', 'workgroup', 'domain', 'forest', 'sharepoint',
                         'owa', 'vpn', 'remote', 'gateway', 'router', 'modem', 'firewall', 'proxy',
                         'cache', 'smtp', 'imap', 'pop3', 'ftp', 'sftp', 'ssh', 'telnet',
                         'rdp', 'vnc', 'citrix', 'vmware', 'esxi', 'vsphere', 'hyperv', 'proxmox',
                         'xenserver', 'openstack', 'swarm', 'marathon', 'rancher', 'openshift', 'terraform', 'ansible',
                         'puppet', 'chef', 'salt', 'jenkins', 'gitlab', 'github', 'bitbucket', 'jira',
                         'confluence', 'bamboo', 'teamcity', 'circleci', 'travis', 'azure', 'gcp', 'googlecloud',
                         'amazonaws', 'cloudfront', 'azurewebsites', 'herokuapp', 'netlify', 'vercel', 'firebaseapp', 'appspot',
                         'cloudfunctions', 'workers', 'r2', 'deta', 'railway', 'koyeb', 'cyclic', 'glitch',
                         'repl', 'replit', 'codepen', 'jsfiddle', 'stackblitz', 'codesandbox', 'gitpod', 'turso',
                         'upstash', 'elastic', 'hls',
                         // Audit31 L2 service suffixes.
                         'wpad', 'isatap', 'broadcasthost', 'teredo', '6to4', 'nat64', 'dns64', 'dhcp',
                         'bootp', 'pxe', 'tftp', 'nfs', 'smb', 'cifs', 'afp', 'webdav', 'caldav', 'carddav',
                         'ldap', 'ldaps', 'kerberos', 'radius', 'tacacs', 'snmp', 'syslog', 'ntp', 'mdns',
                         'llmnr', 'netbios', 'wins', 'samba', 'cups', 'ipp', 'airprint', 'chromecast',
                         'airplay', 'dlna', 'upnp', 'ssdp', 'zigbee', 'zwave', 'matter', 'homekit', 'alexa',
                         'smartthings', 'hubitat', 'homeassistant', 'hass', 'openhab', 'domoticz', 'pihole',
                         'adguard', 'unbound', 'powerdns', 'adhoc', 'dht', 'bittorrent', 'hypercore',
                         'element', 'signal', 'telegram', 'whatsapp', 'threema', 'briar', 'session',
                         'simplex', 'tox', 'jami', 'bigbluebutton', 'fidonet', 'gemini', 'spartan', 'nex',
                         'finger', 'whois', 'daytime', 'chargen', 'echo', 'discard', 'quote', 'systat',
                         'netstat', 'systat2', 'time2',
                         // Audit32 L2 service/device suffixes.
                         'lpd', 'printer', 'scanner', 'fax', 'voip', 'sips', 'h323', 'mgcp', 'rtp',
                         'srtp', 'turn', 'stun', 'ice', 'dtls', 'quic', 'capnp', 'msgpack', 'bson',
                         'cbor', 'soap', 'websocket', 'socketio', 'postgresql', 'mongodb',
                         'duplicati', 'restic', 'borg', 'rsync', 'rclone', 'minio', 'ceph',
                         'gluster', 'iscsi', 'esphome', 'tasmota', 'shelly', 'sonoff', 'tuya',
                         'smartlife', 'yeelight', 'lifx', 'nanoleaf', 'govee', 'wiz', 'hue',
                         'tradfri', 'ring', 'nest', 'arlo', 'wyze', 'blink', 'eufy', 'reolink',
                         'hikvision', 'dahua', 'axis', 'frigate', 'blueiris', 'zoneminder',
                         'motioneye', 'shinobi', 'scrypted', 'homebridge', 'hoobs', 'hyperion',
                         'wled', 'ledfx', 'xlights', 'falcon', 'kulp',
                         // Audit33 L2 service/device suffixes (+i2p parity).
                         'snmptrap', 'cast', 'miracast', 'bluetooth', 'thread', 'ifttt', 'zapier',
                         'nodered', 'jeedom', 'fhem', 'iobroker', 'technitium', 'blocky',
                         'dnsmasq', 'squid', 'privoxy', 'jabber', 'irc', 'znc', 'mumble', 'murmur',
                         'teamspeak', 'mattermost', 'rocket', 'zulip', 'bacnet', 'modbus', 'opcua',
                         'profinet', 'ethercat', 'canopen', 'knx', 'dali', 'enocean', 'insteon',
                         'lutron', 'crestron', 'control4', 'aqara', 'mijia', 'roomba', 'irobot',
                         'ecovacs', 'roborock', 'dreame', 'lockly', 'august', 'schlage', 'kwikset',
                         'ultraloq', 'ecobee', 'honeywell', 'sensi', 'emerson', 'venstar',
                         'aprilaire', 'carrier', 'trane', 'lennox', 'goodman', 'rheem', 'york',
                         'asustor', 'terramaster', 'lacie', 'sandisk', 'kingston', 'crucial',
                         'belkin', 'amplifi', 'eero', 'orbi', 'velop', 'deco', 'archer',
                         'nighthawk', 'ruckus', 'aruba', 'meraki', 'libsql', 'trino', 'presto',
                         'spark', 'hadoop', 'hdfs', 'hive', 'impala', 'aerospike', 'gitea',
                         'forgejo', 'gogs', 'sourcehut', 'pagure', 'phabricator', 'gerrit',
                         'appveyor', 'concourse', 'drone', 'woodpecker', 'argocd', 'flux',
                         'spinnaker', 'rundeck', 'pulumi', 'vagrant', 'packer', 'redpanda',
                         'airflow', 'prefect', 'dagster', 'luigi', 'supervisor', 'monit', 'nagios',
                         'zabbix', 'icinga', 'sensu', 'prometheus', 'grafana', 'graphite',
                         'telegraf', 'victoriametrics', 'thanos', 'tempo', 'jaeger', 'zipkin',
                         'splunk', 'graylog', 'fluentd', 'fluentbit', 'logstash', 'kibana',
                         'filebeat', 'metricbeat', 'dovecot', 'postfix', 'exim', 'sendmail',
                         'zimbra', 'mailcow', 'mailu', 'modoboa', 'iredmail', 'exchange',
                         'autodiscover', 'activesync', 'onedrive', 'openmeetings', 'gotomeeting',
                         'bluejeans', 'chime', 'roku', 'firetv', 'appletv', 'androidtv',
                         'googletv', 'shield', 'mibox', 'i2p',
                         // Audit34 L2 service/device suffixes (docker stays SDK LAN, webhook refuses).
                         'wemo', 'kasa', 'tapo', 'meross', 'switchbot', 'amcrest', 'lorex',
                         'swann', 'hanwha', 'uniview', 'tiandy', 'geovision', 'vivotek', 'mobotix',
                         'pelco', 'avigilon', 'milestone', 'genetec', 'fortinet', 'fortigate',
                         'paloalto', 'sonicwall', 'watchguard', 'sophos', 'checkpoint', 'juniper',
                         'cisco', 'arista', 'canon', 'epson', 'brother', 'lexmark', 'ricoh',
                         'xerox', 'kyocera', 'konica', 'zebra', 'datalogic', 'cognex', 'keyence',
                         'wago', 'beckhoff', 'abb', 'schneider', 'rockwell', 'omron', 'fanuc',
                         'kuka', 'yaskawa', 'dobot', 'vespa', 'riak', 'leveldb', 'rocksdb',
                         'snowflake', 'bigquery', 'redshift', 'databricks', 'kinesis', 'pubsub',
                         'eventhub', 'servicebus', 'sqs', 'sns', 'coap', 'podman',
                         'containerd', 'portainer', 'helm', 'kustomize', 'skaffold', 'buildkite',
                         'earthly', 'dagger', 'bazel', 'gradle', 'maven', 'nuget', 'npm', 'yarn',
                         'pnpm', 'bun', 'deno', 'datadog', 'newrelic', 'dynatrace', 'appdynamics',
                         'sumologic', 'loggly', 'papertrail', 'vector', 'sentry', 'rollbar',
                         'bugsnag', 'honeybadger', 'logrocket', 'fullstory', 'hotjar', 'mixpanel',
                         'amplitude', 'segment', 'heap', 'pendo', 'slack', 'discord', 'guilded',
                         'revolt', 'wire', 'viber', 'wechat', 'kakao', 'zalo', 'plex', 'jellyfin',
                         'emby', 'kodi', 'vlc', 'ffmpeg', 'obs', 'twitch', 'youtube', 'vimeo',
                         'bilibili', 'kick', 'rumble', 'navidrome', 'airsonic', 'subsonic',
                         'mopidy', 'volumio', 'sonos', 'bose', 'denon', 'marantz', 'yamaha',
                         // Audit35 L2 service/device suffixes.
                         'homey', 'vera', 'fibaro', 'aeotec', 'zooz', 'inovelli',
                         'caseta', 'leviton', 'geeni', 'feit', 'cync', 'sony',
                         'jvc', 'kenwood', 'integra', 'anthem', 'arcam', 'nad',
                         'cambridge', 'rotel', 'parasound', 'emotiva', 'svs', 'klipsch',
                         'polk', 'paradigm', 'focal', 'kef', 'elac', 'wharfedale',
                         'tannoy', 'harbeth', 'spendor', 'proac', 'atc', 'pmc',
                         'genelec', 'krk', 'mackie', 'presonus', 'behringer', 'focusrite',
                         'motu', 'rme', 'antelope', 'audient', 'ssl', 'neve',
                         'hassio', 'lexar', 'adata', 'corsair', 'edgerouter', 'edgeswitch',
                         'airmax', 'airfiber', 'nanostation', 'routeros', 'chr', 'omada',
                         'vigi', 'readynas', 'rog', 'zenwifi', 'lyra', 'covr',
                         'nebula', 'multy', 'engenius', 'cambium', 'cnmaestro', 'cnwave',
                         'epmp', 'radwin', 'siklu', 'etherhaul', 'wireguard', 'pritunl',
                         'outline', 'shadowsocks', 'v2ray', 'xray', 'trojan', 'hysteria',
                         'tuic', 'naiveproxy', 'singbox', 'clash', 'mihomo', 'surge',
                         'quantumult', 'loon', 'stash', 'shadowrocket', 'openvpnas', 'fortimanager',
                         'fortianalyzer', 'panorama', 'prismaaccess', 'gskill', 'teamgroup', 'pny',
                         'western-digital', 'definitive', 'bowers', 'wilkins', 'qacoustics', 'monitor-audio',
                         'adam-audio', 'universal-audio', 'apollo', 'empirical-labs', 'distressor', 'pultec',
                         'fairchild', 'hanwha-techwin', 'samsung',
                         'onkyo', 'pioneer', 'jbl',
                         // Audit36 L2 service/device + LAN/alt-root suffixes.
                         'sengled', 'ewelink', 'loxone', 'savant', 'elan', 'urc', 'rti',
                         'alarmdotcom', 'adt', 'vivint', 'simplisafe', 'wisenet', 'idis',
                         'exacq', 'nightowl', 'zmodo', 'resideo', 'daikin', 'mitsubishi',
                         'fujitsu', 'haier', 'midea', 'gree', 'aux', 'hisense', 'tcl', 'vizio',
                         'harman', 'devialet', 'naim', 'linn', 'bluesound', 'wiim', 'auralic',
                         'lumin', 'ddwrt', 'untangle', 'barracuda', 'extreme', 'brocade',
                         'dell', 'hpe', 'lenovo', 'supermicro', 'gigabyte', 'asrock', 'msi',
                         'evga', 'zotac', 'sapphire', 'xfx', 'powercolor', 'lg', 'bosch',
                         'panasonic', 'toshiba', 'hitachi', 'priv', 'home', 'lan', 'local',
                         'internal', 'intranet', 'corp', 'arpa', 'onion', 'bit', 'eth',
                         'crypto', 'zil', 'wallet', 'private', 'localdomain',
                         ],
                        true))) {
                throw $bad();
            }
            if (!$isIpv4 && self::embeddedPrivateHost($dns)) {
                throw $bad();
            }
            if (!$isIpv4 && self::audit37HostBlocked($dns)) {
                throw $bad();
            }
            foreach ($labels as $label) {
                // Audit24 platform L6: underscore hosts refuse,
                // like JS/Python.
                // Audit28 platform L2: LDH labels only.
                if ($label === '' || strlen($label) > 63
                    || preg_match('/^[A-Za-z0-9-]+$/', $label) !== 1
                    || strpos($label, '_') !== false
                    || $label[0] === '-'
                    || substr($label, -1) === '-'
                ) {
                    throw $bad();
                }
            }
        }
        if ($scheme === 'http' && !self::isLoopbackHost($host)) {
            throw new ValidationError(
                'http:// sirf loopback (localhost/127.x/::1) par '
                . 'chalega; dusre host ke liye https:// use karo'
            );
        }
        $hostForUrl = strpos($host, ':') !== false
            ? '[' . strtolower($host) . ']'
            : strtolower($host);
        $normalized = $scheme . '://' . $hostForUrl
            . ($port !== null ? ':' . $port : '');
        return [$normalized, $scheme, $host];
    }

    private static function isLoopbackHost(string $host): bool
    {
        $h = strtolower(str_ends_with($host, '.')
            ? substr($host, 0, -1) : $host);
        if ($h === 'localhost' || $h === '::1') {
            return true;
        }
        if (preg_match('/^127\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$/', $h) === 1) {
            foreach (explode('.', $h) as $octet) {
                if ((int) $octet > 255) {
                    return false;
                }
            }
            return true;
        }
        return $h === '0:0:0:0:0:0:0:1';
    }

    /** Token mein ;/whitespace/control = header/cookie injection. */
    private static function isBadToken(string $value): bool
    {
        return preg_match('/[\x00-\x20\x7F;]/', $value) === 1
            || strpos($value, "\xC2\xA0") !== false;
    }

    /** SSE retry: hint 250ms..30s mein bandho. */
    private static function clampRetry(string $value): ?int
    {
        if (preg_match('/^-?[0-9]+$/', $value) !== 1) {
            return null;
        }
        $n = (int) $value; // bahut badi sankhya PHP_INT_MAX par rukti hai
        if ($n < self::MIN_RETRY_MS) {
            return self::MIN_RETRY_MS;
        }
        if ($n > self::MAX_RETRY_MS) {
            return self::MAX_RETRY_MS;
        }
        return $n;
    }

    private function plainCookie(): string
    {
        return strpos($this->sessionCookie, '__Host-') === 0
            ? substr($this->sessionCookie, 7)
            : $this->sessionCookie;
    }

    private function hostCookie(): string
    {
        return '__Host-' . $this->plainCookie();
    }

    /** API key turant band karo (logout/MFA par khud bhi hota hai). */
    public function clearApiKey(): void
    {
        $this->apiKey = null;
    }

    /** Nayi API key lagao; null/khali = band. */
    public function setApiKey(?string $key): void
    {
        if ($key !== null && $key !== '' && self::isBadToken($key)) {
            throw new ValidationError(
                'api_key mein whitespace/;/control nahi ho sakta'
            );
        }
        $this->apiKey = ($key === null || $key === '') ? null : $key;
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

    /**
     * Audit4 L11: CR/LF wali value kabhi header line mein na jaye.
     */
    private static function assertNoCrlf(string $value, string $what): void
    {
        if (preg_match('/[\r\n]/', $value) === 1) {
            throw new ValidationError(
                "$what mein CR/LF nahi ho sakta"
            );
        }
    }

    /**
     * Audit4 L8: server ke Content-Disposition filename ko
     * surakshit basename banao — separators/control hatao, taaki
     * directory se jodne par traversal na ho.
     */
    private static function safeFilename(
        ?string $raw,
        string $fallback
    ): string {
        if ($raw === null) {
            return $fallback;
        }
        $base = basename(str_replace('\\', '/', $raw));
        $cleaned = trim((string) preg_replace(
            '/[\x00-\x1F\x7F]/',
            '',
            $base
        ));
        if ($cleaned === '' || $cleaned === '.' || $cleaned === '..') {
            return $fallback;
        }
        return $cleaned;
    }

    /** @param mixed $value */
    private static function checkId($value, string $what = 'id'): string
    {
        // Audit4 L12: sirf int ya string id chalega; bool/array/
        // object/null/float ko cast karke aage nahi bhejte.
        if (!is_int($value) && !is_string($value)) {
            throw new ValidationError(
                "Invalid $what: id int ya string hona chahiye"
            );
        }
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
        $cookieHeader = $this->cookieHeaderFor($path);
        if ($cookieHeader !== null) {
            $headers['Cookie'] = $cookieHeader;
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
            // Audit4 L11: cookie/CSRF/language/key jo bhi ho,
            // CRLF wali header line kabhi bahar na jaye.
            self::assertNoCrlf((string) $k, 'header name');
            self::assertNoCrlf((string) $v, "header $k");
            $lines[] = $k . ': ' . $v;
        }
        return $lines;
    }

    /**
     * Sirf ek canonical session cookie jati hai (__Host- https
     * par pehle, plain http par pehle); Path/Secure/Expires ka
     * samman hota hai.
     */
    private function cookieHeaderFor(string $path): ?string
    {
        $names = $this->scheme === 'https'
            ? [$this->hostCookie(), $this->plainCookie()]
            : [$this->plainCookie(), $this->hostCookie()];
        foreach ($names as $name) {
            if (!isset($this->cookies[$name])) {
                continue;
            }
            $cookie = $this->cookies[$name];
            if ($cookie['expires'] !== null
                && $cookie['expires'] <= time()
            ) {
                unset($this->cookies[$name]);
                continue;
            }
            if ($cookie['secure'] && $this->scheme !== 'https') {
                continue;
            }
            $cookiePath = $cookie['path'];
            $pathOk = $path === $cookiePath
                || (strpos($path, $cookiePath) === 0
                    && (substr($cookiePath, -1) === '/'
                        || (strlen($path) > strlen($cookiePath)
                            && $path[strlen($cookiePath)] === '/')));
            if (!$pathOk) {
                continue;
            }
            return $name . '=' . $cookie['value'];
        }
        return null;
    }

    /** @param array<int,string> $responseHeaders raw header lines */
    private function storeCookies(array $responseHeaders, int $status): void
    {
        // Redirect/error jawab se cookie kabhi mat rakho.
        if (($status >= 300 && $status < 400) || $status >= 400) {
            return;
        }
        foreach ($responseHeaders as $line) {
            if (stripos($line, 'Set-Cookie:') !== 0) {
                continue;
            }
            $raw = trim(substr($line, strlen('Set-Cookie:')));
            $parts = explode(';', $raw);
            $first = $parts[0];
            $eq = strpos($first, '=');
            if ($eq === false) {
                continue;
            }
            $name = trim(substr($first, 0, $eq));
            // Sirf session cookie (plain ya __Host- variant).
            if ($name !== $this->plainCookie()
                && $name !== $this->hostCookie()
            ) {
                continue;
            }
            $value = trim(substr($first, $eq + 1));
            // Audit4 L11: CRLF/control wala cookie naam/value
            // jar mein mat rakho; woh agli request mein header
            // splitting ban sakta hai.
            if (preg_match('/[\x00-\x20\x7F]/', $name) === 1
                || preg_match('/[\x00-\x1F\x7F]/', $value) === 1
            ) {
                continue;
            }
            $attrs = [];
            foreach (array_slice($parts, 1) as $part) {
                $attrEq = strpos($part, '=');
                if ($attrEq === false) {
                    $attrs[strtolower(trim($part))] = '';
                } else {
                    $attrs[strtolower(trim(substr($part, 0, $attrEq)))]
                        = trim(substr($part, $attrEq + 1));
                }
            }
            $now = time();
            $maxAge = isset($attrs['max-age'])
                && preg_match('/^-?[0-9]+$/', $attrs['max-age']) === 1
                ? (int) $attrs['max-age'] : null;
            $expires = null;
            if (isset($attrs['expires'])) {
                $parsed = strtotime($attrs['expires']);
                $expires = $parsed === false ? null : $parsed;
            }
            $delete = $value === ''
                || ($maxAge !== null && $maxAge <= 0)
                || ($maxAge === null && $expires !== null
                    && $expires <= $now);
            if ($delete) {
                unset($this->cookies[$name]);
                continue;
            }
            if (self::isBadToken($value)) {
                continue;
            }
            if (isset($attrs['domain'])) {
                $domain = strtolower(ltrim($attrs['domain'], '.'));
                if ($domain !== strtolower($this->host)) {
                    continue;
                }
            }
            $cookiePath = isset($attrs['path'])
                && strpos($attrs['path'], '/') === 0
                ? $attrs['path'] : '/';
            $secure = array_key_exists('secure', $attrs);
            if ($name === $this->hostCookie()
                && ($this->scheme !== 'https' || !$secure
                    || $cookiePath !== '/')
            ) {
                continue; // __Host- sirf https + Secure + Path=/
            }
            $this->cookies[$name] = [
                'value' => $value,
                'path' => $cookiePath,
                'secure' => $secure,
                'expires' => ($maxAge !== null && $maxAge > 0)
                    ? $now + $maxAge : $expires,
            ];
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
        // Overall deadline: wrapper timeout har read par lagta
        // hai, isliye bachi hui deadline har fread se pehle phir
        // set hoti hai aur kul samay deadline se bandha rehta hai
        // (ek read ki granularity tak). Body 16 MiB cap par rukti
        // hai. Redirect follow nahi hota (credentials dusri
        // origin par na jayein); 3xx caller ko ProtocolError milta
        // hai.
        $deadline = microtime(true) + ($timeout ?? $this->timeout);
        $remaining = max(0.001, $deadline - microtime(true));
        $context = stream_context_create([
            'http' => [
                'method' => $method,
                'header' => implode("\r\n", $headerLines),
                'content' => $body ?? '',
                'ignore_errors' => true,
                // Audit4 H1: redirect kabhi follow mat karo — wrapper
                // Cookie/Authorization/X-CSRF-Token aur body dusre
                // origin ko bhej deta tha. 3xx neeche typed
                // ProtocolError (redirect_refused) banta hai.
                'follow_location' => 0,
                'max_redirects' => 1,
                // Task 182: wrapper timeout bachi hui overall
                // deadline tak hi; body reads bhi usi se bandhe hain.
                'timeout' => $remaining,
            ],
            'ssl' => [
                // Certificate verification band NAHI karte — kabhi nahi.
                'verify_peer' => true,
                'verify_peer_name' => true,
            ],
        ]);
        // $http_response_header PHP is scope mein bhar deta hai.
        $http_response_header = [];
        $stream = @fopen($url, 'rb', false, $context);
        if ($stream === false) {
            throw new NetworkError(
                'GharBase server tak nahi pahunch paye / cannot reach '
                . $this->baseUrl . ': network error'
            );
        }
        $status = 0;
        foreach ($http_response_header as $line) {
            if (preg_match('#^HTTP/\S+ (\d{3})#', $line, $m) === 1) {
                $status = (int) $m[1];
            }
        }
        if ($status >= 300 && $status < 400) {
            // Audit4 H1: 3xx par cookie store nahi hoti aur body
            // padhi bhi nahi jati; stream band karke typed error.
            fclose($stream);
            throw new ProtocolError(
                'Server ne redirect bheja; suraksha ke liye roka gaya'
                . ' / server sent a redirect; refused for safety',
                'redirect_refused',
                $status
            );
        }
        // Task 182 strict jar: storeCookies khud bhi 3xx/error
        // jawab ki cookie refuse karta hai (dohari suraksha).
        $this->storeCookies($http_response_header, $status);
        $result = '';
        try {
            while (!feof($stream)) {
                $left = $deadline - microtime(true);
                if ($left <= 0) {
                    throw new NetworkError(
                        'GharBase server tak nahi pahunch paye / '
                        . 'cannot reach ' . $this->baseUrl
                        . ': timeout (body adhoora)'
                    );
                }
                $sec = (int) floor($left);
                $usec = (int) round(($left - $sec) * 1000000);
                stream_set_timeout($stream, $sec, $usec);
                $chunk = fread($stream, 8192);
                if ($chunk === false || $chunk === '') {
                    $meta = stream_get_meta_data($stream);
                    if (!empty($meta['timed_out'])) {
                        throw new NetworkError(
                            'GharBase server tak nahi pahunch paye / '
                            . 'cannot reach ' . $this->baseUrl
                            . ': timeout (body adhoora)'
                        );
                    }
                    if (feof($stream)) {
                        break;
                    }
                    usleep(1000);
                    continue;
                }
                $result .= $chunk;
                if (strlen($result) > self::MAX_BODY_BYTES) {
                    throw new PayloadTooLargeError(
                        'Response body 16 MiB cap se bada hai / '
                        . 'response too large',
                        null,
                        $status
                    );
                }
            }
        } finally {
            fclose($stream);
        }
        return [$status, $result, $http_response_header];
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
        if ($this->csrfToken !== null
            || $this->cookieHeaderFor('/api/v1/auth/me') === null
        ) {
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
        if ($status >= 300 && $status < 400) {
            throw new ProtocolError(
                "Redirect follow nahi hota (HTTP $status)",
                null,
                $status
            );
        }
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
        // Audit4 L5: login ki tarah setup bhi pehle stale auth
        // saaf karta hai; fail setup purana session/user nahi
        // chhodta aur request purani cookie/CSRF nahi le jati.
        $this->clearAuthState();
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
            $this->clearApiKey(); // MFA-pending mein API key bhi band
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

    /** Server logout + local cookies/CSRF/API key hamesha saaf. */
    public function logout(): void
    {
        try {
            $this->requestJson('POST', '/api/v1/auth/logout', new \stdClass());
        } finally {
            $this->clearAuthState();
            $this->clearApiKey();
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
        foreach (['read_rule', 'write_rule', 'owner_only',
            'admin_password'] as $key) {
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
            } elseif (is_array($item) && count($item) === 3
                && is_string($item[0]) && is_string($item[1])
            ) {
                $filter = new GharFilter($item[0], $item[1], $item[2]);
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
     * Options listRows wale, plus page_size (default 100) aur
     * max_pages (default 10000; null = explicit unbounded
     * opt-out, Audit10 L7 — ever-incrementing cursor wala
     * buggy/hostile server hamesha loop nahi kar sakta).
     *
     * @param array<string,mixed> $options
     * @return \Generator<int,array<string,mixed>>
     */
    public function iterRows(string $table, array $options = []): \Generator
    {
        $pageSize = isset($options['page_size'])
            ? (int) $options['page_size'] : 100;
        unset($options['page_size']);
        $maxPages = array_key_exists('max_pages', $options)
            ? $options['max_pages'] : self::DEFAULT_MAX_PAGES;
        unset($options['max_pages']);
        if ($maxPages !== null
            && (!is_int($maxPages) || $maxPages < 1)
        ) {
            throw new ValidationError(
                'max_pages positive int ya null hona chahiye / '
                . 'max_pages must be a positive int or null'
            );
        }
        $offset = isset($options['offset']) ? (int) $options['offset'] : 0;
        $cursor = $options['cursor'] ?? null;
        unset($options['offset'], $options['cursor'], $options['limit']);
        $seenCursors = [];
        if (is_string($cursor) && $cursor !== '') {
            $seenCursors[$cursor] = true;
        }
        $pages = 0;
        while (true) {
            if ($maxPages !== null && $pages >= $maxPages) {
                throw new ProtocolError(
                    "iterRows $maxPages pages se aage gaya / "
                    . 'pagination page bound exceeded (max_pages)'
                );
            }
            $pages++;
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
                // Audit4 L7: dohraaya cursor matlab server aage
                // nahi badh raha; hamesha ke loop ki jagah error.
                if (isset($seenCursors[(string) $cursor])) {
                    throw new ProtocolError(
                        'Server ne dohraaya next_cursor bheja; '
                        . 'paging roki'
                    );
                }
                $seenCursors[(string) $cursor] = true;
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
        // strict_types: server id int ho to bhi string param chalega.
        $fileId = (string) ($record['id'] ?? '');
        if (!empty($options['preview_only'])) {
            return $this->previewCsvImport(
                $table,
                $fileId,
                $options['mapping'] ?? null
            );
        }
        return $this->importCsv(
            $table,
            $fileId,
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
        if ($status >= 300 && $status < 400) {
            throw new ProtocolError(
                "Redirect follow nahi hota (HTTP $status)",
                null,
                $status
            );
        }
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
            $filename = self::safeFilename($m[1], $filename);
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
        foreach (['events', 'tables', 'fields', 'admin_password']
            as $key) {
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
        $allowed = ['name', 'url', 'events', 'tables', 'fields',
            'enabled', 'admin_password'];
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

    /**
     * Audit9 L6: step-up -- $adminPassword zaroori hai.
     *
     * @param mixed $webhookId
     */
    public function deleteWebhook($webhookId, ?string $adminPassword = null): array
    {
        return $this->requestJson(
            'DELETE',
            '/api/v1/webhooks/' . self::checkId($webhookId, 'webhook id'),
            $adminPassword !== null
                ? ['admin_password' => $adminPassword]
                : new \stdClass()
        );
    }

    /**
     * Naya signing secret, ek baar dikhta hai; purana turant band.
     *
     * @param mixed $webhookId
     */
    public function rotateWebhookSecret($webhookId, ?string $adminPassword = null): array
    {
        return $this->requestJson(
            'POST',
            '/api/v1/webhooks/' . self::checkId($webhookId, 'webhook id')
                . '/rotate-secret',
            $adminPassword !== null
                ? ['admin_password' => $adminPassword]
                : new \stdClass()
        );
    }

    /**
     * Test delivery queue + ek bounded koshish abhi; return
     * ['delivery' => {...}] (fail queue mein rehta hai).
     *
     * @param mixed $webhookId
     */
    public function testWebhook($webhookId, ?string $adminPassword = null): array
    {
        return $this->requestJson(
            'POST',
            '/api/v1/webhooks/' . self::checkId($webhookId, 'webhook id')
                . '/test',
            $adminPassword !== null
                ? ['admin_password' => $adminPassword]
                : new \stdClass()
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
        if ($status >= 300 && $status < 400) {
            throw new ProtocolError(
                "Redirect follow nahi hota (HTTP $status)",
                null,
                $status
            );
        }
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
        ?string $filename = null,
        int $maxUploadBytes = 10 * 1024 * 1024
    ): array {
        // Audit9 platform L7: size cap BEFORE reading the whole
        // file (server per-file default 10 MiB); bounded read.
        $size = @filesize($path);
        if ($size === false) {
            throw new ValidationError("File padh nahi paye: $path");
        }
        if ($size > $maxUploadBytes) {
            throw new ValidationError(
                "File bahut badi hai (>$maxUploadBytes bytes) / "
                . "upload exceeds the $maxUploadBytes-byte cap");
        }
        $fh = @fopen($path, 'rb');
        if ($fh === false) {
            throw new ValidationError("File padh nahi paye: $path");
        }
        $bytes = '';
        while (!feof($fh) && strlen($bytes) <= $maxUploadBytes) {
            $chunk = fread($fh, 1048576);
            if ($chunk === false) {
                fclose($fh);
                throw new ValidationError("File padh nahi paye: $path");
            }
            $bytes .= $chunk;
        }
        fclose($fh);
        if (strlen($bytes) > $maxUploadBytes) {
            throw new ValidationError(
                "File bahut badi hai (>$maxUploadBytes bytes) / "
                . "upload exceeds the $maxUploadBytes-byte cap");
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
        if ($status >= 300 && $status < 400) {
            throw new ProtocolError(
                "Redirect follow nahi hota (HTTP $status)",
                null,
                $status
            );
        }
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
            // Audit4 L10: timeout na do to bhi lamba explicit
            // timeout rakho, warna wrapper default_socket_timeout
            // (aam taur par 60s) stream ko beech mein kaat deta hai.
            'timeout' => $timeoutSeconds ?? 86400.0,
        ];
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
            throw new NetworkError(
                'GharBase server tak nahi pahunch paye / cannot reach '
                . $this->baseUrl . ': network error'
            );
        }
        $status = 0;
        foreach ($http_response_header as $line) {
            if (preg_match('#^HTTP/\S+ (\d{3})#', $line, $m) === 1) {
                $status = (int) $m[1];
            }
        }
        if ($status >= 300 && $status < 400) {
            // Audit4 H1: SSE redirect bhi follow nahi hota; 3xx
            // cookie store nahi hoti, typed redirect_refused.
            fclose($stream);
            throw new ProtocolError(
                'Server ne redirect bheja; suraksha ke liye roka gaya'
                . ' / server sent a redirect; refused for safety',
                'redirect_refused',
                $status
            );
        }
        // Task 182: strict jar (3xx/error cookie refuse) aur
        // non-200 error body 16 MiB cap ke saath padhi jati hai.
        $this->storeCookies($http_response_header, $status);
        if ($status !== 200) {
            $raw = stream_get_contents(
                $stream,
                self::MAX_BODY_BYTES + 1
            );
            fclose($stream);
            if ($raw !== false && strlen($raw) > self::MAX_BODY_BYTES) {
                throw new PayloadTooLargeError(
                    'Response body 16 MiB cap se bada hai / '
                    . 'response too large',
                    null,
                    $status
                );
            }
            // 3xx upar hi redirect_refused se ruk chuka hai.
            $payload = json_decode($raw === false ? '' : $raw, true);
            throw errorFromEnvelope(
                $status,
                is_array($payload) ? ($payload['error'] ?? []) : [],
                self::retryAfter($http_response_header)
            );
        }
        // Audit4 L10: redirect follow nahi hota, isliye 3xx body ko
        // SSE samajhkar parse mat karo. Sirf 200 +
        // text/event-stream asal stream hai.
        $contentType = '';
        foreach ($http_response_header as $line) {
            if (stripos($line, 'Content-Type:') === 0) {
                $contentType = trim(substr($line, strlen('Content-Type:')));
            }
        }
        if ($status !== 200
            || stripos($contentType, 'text/event-stream') !== 0
        ) {
            fclose($stream);
            throw new ProtocolError(
                'Events stream 200 text/event-stream nahi hai '
                . "(HTTP $status, $contentType)",
                null,
                $status
            );
        }
        $effectiveTimeout = $timeoutSeconds ?? 86400.0;
        $sec = (int) floor($effectiveTimeout);
        $usec = (int) round(($effectiveTimeout - $sec) * 1000000);
        stream_set_timeout($stream, $sec, $usec);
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
        $eventBytes = 0;
        while (($raw = fgets($stream, self::MAX_SSE_BYTES + 2)) !== false) {
            if (strlen($raw) > self::MAX_SSE_BYTES
                && substr($raw, -1) !== "\n"
            ) {
                throw new ProtocolError(
                    'SSE line 1 MiB cap se badi hai'
                );
            }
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
                $eventBytes = 0;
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
            $eventBytes += strlen($value) + 1;
            if ($eventBytes > self::MAX_SSE_BYTES) {
                throw new ProtocolError(
                    'SSE event 1 MiB cap se bada hai'
                );
            }
            if ($field === 'data') {
                $dataLines[] = $value;
            } elseif ($field === 'event') {
                $eventName = $value === '' ? 'message' : $value;
            } elseif ($field === 'id' && strpos($value, "\0") === false) {
                $eventId = $value;
            } elseif ($field === 'retry') {
                $retry = self::clampRetry($value);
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
        $names = $this->scheme === 'https'
            ? [$this->hostCookie(), $this->plainCookie()]
            : [$this->plainCookie(), $this->hostCookie()];
        foreach ($names as $name) {
            if (!isset($this->cookies[$name])) {
                continue;
            }
            $cookie = $this->cookies[$name];
            if ($cookie['expires'] !== null
                && $cookie['expires'] <= time()
            ) {
                unset($this->cookies[$name]);
                continue;
            }
            return $cookie['value'];
        }
        return null;
    }
}
