<?php
declare(strict_types=1);

/**
 * GharBase PHP SDK tests — zero dependencies, koi PHPUnit nahi.
 * Chalao: php tests/gharbase_test.php
 *
 * Ye offline unit tests hain (validation, filter encoding, error
 * mapping). Live server ke khilaf shapes conformance_check.py
 * prove karta hai; asal PHP live run PHP wali machine par hoga
 * (example/example.php dekho). Seema README mein likhi hai.
 */

require_once __DIR__ . '/../src/GharBaseClient.php';

use GharBase\AuthError;
use GharBase\GharBaseClient;
use GharBase\GharFilter;
use GharBase\MfaRequiredError;
use GharBase\NetworkError;
use GharBase\RateLimitError;
use GharBase\ValidationError;
use function GharBase\errorFromEnvelope;

$passed = 0;
$failed = 0;

function check(string $name, bool $cond): void
{
    global $passed, $failed;
    if ($cond) {
        $passed++;
        echo "ok - $name\n";
    } else {
        $failed++;
        echo "FAIL - $name\n";
    }
}

function throws(string $name, string $cls, callable $fn): void
{
    try {
        $fn();
        check($name, false);
    } catch (Throwable $e) {
        check($name, $e instanceof $cls);
    }
}

// Filter encoding: column:op:<JSON value>, type bane rahein.
check('filter int', (new GharFilter('balance', 'gte', 100))->encode()
    === 'balance:gte:100');
check('filter hindi text', (new GharFilter('title', 'search_hi', 'kitab'))->encode()
    === 'title:search_hi:"kitab"');
check('filter in list', (new GharFilter('id', 'in', [1, 2]))->encode()
    === 'id:in:[1,2]');
check('filter is_null', (new GharFilter('phone', 'is_null', true))->encode()
    === 'phone:is_null:true');

$gb = new GharBaseClient('http://127.0.0.1:8765');
check('session null logged out', $gb->sessionToken() === null);

throws('bad base url', ValidationError::class, function () {
    new GharBaseClient('127.0.0.1:8765');
});
throws('bad table name', ValidationError::class, function () use ($gb) {
    $gb->listRows('Grahak; DROP');
});
throws('bad filter op', ValidationError::class, function () use ($gb) {
    $gb->listRows('grahak', [
        'filters' => [new GharFilter('balance', 'like', 1)],
    ]);
});
throws('limit too big', ValidationError::class, function () use ($gb) {
    $gb->listRows('grahak', ['limit' => 101]);
});
throws('cursor + offset', ValidationError::class, function () use ($gb) {
    $gb->listRows('grahak', ['cursor' => 'abc', 'offset' => 5]);
});
throws('search_hi empty term', ValidationError::class, function () use ($gb) {
    $gb->searchHi('kitabein', 'title', '  ');
});
throws('upload bad ext', ValidationError::class, function () use ($gb) {
    $gb->uploadFile('<?php echo 1;', 'shell.php');
});
throws('mfa code empty', ValidationError::class, function () use ($gb) {
    $gb->completeMfaLogin('challenge', '');
});
throws('webhook bad key', ValidationError::class, function () use ($gb) {
    $gb->updateWebhook(1, ['secret' => 'x']);
});
throws('csv bad mode', ValidationError::class, function () use ($gb) {
    $gb->importCsv('grahak', 'file1', null, 'sometimes');
});

// Error mapping: Hindi pehle, typed class, retry-after.
$e = errorFromEnvelope(401, [
    'code' => 'invalid_credentials',
    'message_en' => 'Wrong password',
    'message_hinglish' => 'Password galat hai',
]);
check('error auth class', $e instanceof AuthError);
check('error hindi first', $e->getMessage() === 'Password galat hai');
check('error english kept', $e->messageEn === 'Wrong password');
$e = errorFromEnvelope(429, ['code' => 'rate_limited'], 42);
check('error rate limit', $e instanceof RateLimitError
    && $e->retryAfter === 42);
$e = new MfaRequiredError('code dalo', 'challenge-1', 1234567890);
check('mfa required shape', $e instanceof AuthError
    && $e->challengeToken === 'challenge-1' && $e->status === 200);

// Audit4 H1: redirect kabhi follow nahi hota.
$src = file_get_contents(__DIR__ . '/../src/GharBaseClient.php');
check('redirect follow_location band hai',
    strpos($src, "'follow_location' => 1") === false
    && substr_count($src, "'follow_location' => 0") >= 2);
check('redirect typed error hai',
    strpos($src, "'redirect_refused'") !== false);
if (function_exists('pcntl_fork')) {
    $attacker = stream_socket_server('tcp://127.0.0.1:0');
    $aName = stream_socket_get_name($attacker, false);
    $origin = stream_socket_server('tcp://127.0.0.1:0');
    $oName = stream_socket_get_name($origin, false);
    $pid = pcntl_fork();
    if ($pid === 0) {
        $conn = @stream_socket_accept($origin, 5);
        if ($conn) {
            $req = '';
            while (strpos($req, "\r\n\r\n") === false) {
                $chunk = fread($conn, 4096);
                if ($chunk === false || $chunk === '') {
                    break;
                }
                $req .= $chunk;
            }
            fwrite($conn, "HTTP/1.1 307 Redirect\r\n"
                . "Location: http://$aName/steal\r\n"
                . "Set-Cookie: gb_session=planted\r\n"
                . "Content-Length: 0\r\nConnection: close\r\n\r\n");
            fclose($conn);
        }
        exit(0);
    }
    $redir = new GharBaseClient('http://' . $oName, [
        'session_token' => 'sess-' . 'raaz', 'api_key' => 'key-' . 'raaz',
    ]);
    try {
        $redir->login('a@example.com', 'raaz-' . 'password');
        check('redirect live refused', false);
    } catch (Throwable $e) {
        check('redirect live refused',
            $e instanceof \GharBase\ProtocolError
            && $e->errorCode === 'redirect_refused'
            && $e->status === 307);
    }
    check('redirect planted cookie nahi',
        $redir->sessionToken() !== 'planted');
    pcntl_waitpid($pid, $st);
    stream_set_blocking($attacker, false);
    check('attacker ko kuch nahi mila',
        @stream_socket_accept($attacker, 0) === false);
    fclose($attacker);
    fclose($origin);
}

// Audit4 M3: base URL sakht, userinfo error mein nahi.
foreach ([
    'http://user:' . 'FAKEPW' . '@127.0.0.1:8765',
    'http://127.0.0.1:8765/path',
    'http://127.0.0.1:8765/?x=1',
    'http://127.0.0.1:8765/#frag',
    'http://example.com:8765',
    'https://user@example.com',
    'javascript:alert(1)',
    '//127.0.0.1:8765',
    // Audit22 M3: typed IDN/deviation hosts refuse; xn-- below.
    "https://\u{212a}.example.com",
    "https://fa\u{00df}.example.com",
    "https://m\u{00fc}nchen.de",
    // Audit28 M2: Cherokee/Adlam/Old Hungarian, format
    // char, leading combining, RTL+digit, unicode-digit
    // hosts refuse (all non-ASCII typed hosts do here).
    "https://\u{13a0}\u{00fc}.example.com",
    "https://\u{1e900}\u{00fc}.example.com",
    "https://\u{10c80}\u{00fc}.example.com",
    "https://a\u{0600}\u{00fc}.example.com",
    "https://\u{0301}\u{00fc}.example.com",
    "https://\u{05d0}1.example.com",
    "https://\u{0661}a.example.com",
    "https://x.\u{0967}\u{0968}\u{0969}",
    // Audit24 L6 parity vectors.
    'https://bad_host.example.com',
    'https://@example.com',
    'https://example.com:0',
    // Audit25 L7 parity vectors.
    'https://example.123',
    // Audit26 L3: hex TLD + alternative roots.
    'https://example.0x7f', 'https://x.gnu',
    'https://x.root',
    // Audit27 L2: next alt roots + numeric final labels.
    'https://x.tor', 'https://x.ipfs', 'https://x.dao',
    'https://x.0b111', 'https://x.0o177', 'https://x.1e3',
    'https://x.+123', 'https://x.0x', 'https://x.00x7f',
    'https://0177.0.0.1',
    // Audit28 L2: next suffixes, sslip/nip, resolver
    // hosts, LDH punctuation.
    'https://x.mesh', 'https://x.ygg', 'https://x.chaos',
    'https://x.earn', 'https://x.pod', 'https://x.node',
    'https://x.namespace', 'https://x.cluster', 'https://x.svc.cluster',
    'https://x.zookeeper', 'https://x.rabbitmq', 'https://x.kafka',
    'https://x.redis', 'https://x.postgres', 'https://x.mysql',
    'https://x.mongo', 'https://x.elasticsearch', 'https://127.0.0.1.sslip.io',
    'https://169.254.169.254.sslip.io', 'https://127-0-0-1.sslip.io', 'https://127-0-0-1.nip.io',
    'https://10-0-0-1.sslip.io', 'https://192-168-1-1.sslip.io', 'https://traefik.me',
    'https://local.gd', 'https://routerlogin.net', 'https://tplinkwifi.net',
    'https://x.a!b', 'https://x.a$b', 'https://x.a|b',
    'https://x.+', 'https://x.1,000',
    // Audit29 L2: next suffixes/DDNS/metadata/wildcard spellings.
    'https://x.base', 'https://x.lokinet', 'https://x.mastodon', 'https://x.deployment',
    'https://x.memcached', 'https://x.synology', 'https://x.duckdns.org',
    'https://x.ngrok-free.app', 'https://x.trycloudflare.com', 'https://metadata.goog',
    'https://0177.0.0.1.sslip.io', 'https://2130706433.sslip.io', 'https://0x7f000001.sslip.io',
    'https://127.1.sslip.io', 'https://127.0.0.1.xip.io',
    // Audit30 L2: next suffixes/DDNS/metadata/embedded suffix-label.
    'https://x.anon', 'https://x.nextcloud', 'https://x.supabase',
    'https://x.fritzbox', 'https://x.intra', 'https://x.vpn',
    'https://x.github', 'https://x.azurewebsites', 'https://x.ddnsfree.com',
    'https://x.pinggy.link', 'https://x.cfargotunnel.com', 'https://metadata.server',
    'https://metadata.google.com', 'https://instance-data', 'https://127.0.0.1.app.sslip.io',
    'https://127-0-0-1-app.sslip.io', 'https://2130706433.app.sslip.io', 'https://0x7f000001.app.sslip.io',
    // Audit31 L2/L6: service/DDNS/metadata + Hanifi Rohingya.
    'https://x.wpad', 'https://x.kerberos', 'https://x.homeassistant', 'https://x.signal',
    'https://x.fidonet', 'https://x.systat2', 'https://x.cloudflareaccess.com', 'https://x.ts.net',
    'https://x.dyndns-home.com', 'https://x.servehttp.com', 'https://metadata.azure.com',
    'https://imds.azure.com', 'https://instance-metadata', "https://\u{10d00}\u{00fc}.example.com",
    // Audit32 L2/L6: service/DDNS/metadata + next IDNA blocks.
    'https://x.lpd', 'https://x.printer', 'https://x.postgresql', 'https://x.hikvision',
    'https://x.homebridge', 'https://x.kulp', 'https://x.ddnss.de', 'https://x.hopto.org',
    'https://x.tplinkdns.com', 'https://x.synology.me', 'https://x.ngrok.dev',
    'https://x.sslip.io', 'https://x.netbird.cloud', 'https://x.tailscale.net',
    'https://metadata.google', 'https://metadata.aliyun.com', 'https://metadata.openstack.org',
    'https://ec2-metadata', 'https://metadata.ecs.internal',
    "https://\u{11b60}\u{00fc}.example.com", "https://\u{16120}\u{00fc}.example.com",
    "https://\u{10960}\u{00fc}.example.com", "https://\u{16ea0}\u{00fc}.example.com",
    "https://\u{18d20}\u{00fc}.example.com",
    // Audit33 L2/L6: service/DDNS/metadata + IDNA tails.
    'https://x.snmptrap', 'https://x.mibox', 'https://x.i2p', 'https://x.crabdance.com',
    'https://x.plex.direct', 'https://127.0.0.1.plex.direct', 'https://metadata.oracle.com',
    'https://metadata.aws', "https://\u{620}\u{00fc}.example.com",
    "https://\u{16d70}\u{00fc}.example.com",
    // Audit34 L2: service/DDNS/tunnel/metadata/localho.st tails.
    'https://x.wemo', 'https://x.fortinet', 'https://x.podman',
    'https://x.devtunnels.ms', 'https://x.dyndns-free.com', 'https://metadata.contabo.com',
    'https://metadata.gcp.cloud', 'https://instance-data.cloud', 'https://127.0.0.1.localho.st',
    'https://x.localho.st',
    // Audit35 L2: service/DDNS/tunnel/metadata/inlets tails.
    'https://x.homey', 'https://x.wireguard', 'https://x.freemyip.com', 'https://metadata.gcp.network', 'https://metadata.digitalocean.cloud', 'https://127.0.0.1.inlets.dev',
    'https://x.sengled', 'https://x.bosch', 'https://x.local', 'https://x.fritz.box', 'https://x.no-ip.us', 'https://metadata.heroku.com', 'https://127.0.0.1.feste-ip.net',
    'https://x.sharp', 'https://x.intel', 'https://sharp', 'https://x.no-ip.io', 'https://x.ngrok.xyz', 'https://metadata.heroku.io', 'https://token.io', 'https://127.0.0.1.ddns.io',
    'https://example.com..',
    'https://example.com\\evil.example',
] as $i => $badUrl) {
    throws("bad base url $i", ValidationError::class, function () use ($badUrl) {
        new GharBaseClient($badUrl);
    });
}
try {
    new GharBaseClient('http://user:' . 'FAKEPW' . '@127.0.0.1:8765');
    check('userinfo error mein pw nahi', false);
} catch (ValidationError $e) {
    check('userinfo error mein pw nahi',
        strpos($e->getMessage(), 'FAKEPW') === false);
}
foreach ([
    'http://localhost:8765',
    'http://127.0.0.2:8765',
    'http://[::1]:8765',
    'https://example.com',
    'https://xn--mnchen-3ya.de',
] as $goodUrl) {
    $c = new GharBaseClient($goodUrl);
    check("good base url $goodUrl", $c->sessionToken() === null);
}
// Audit4 M1/M2: API key clear/set, bura token refuse.
$keyClient = new GharBaseClient('http://127.0.0.1:8765', [
    'api_key' => 'fake-key',
]);
$apiKeyProp = new ReflectionProperty(GharBaseClient::class, 'apiKey');
$apiKeyProp->setAccessible(true);
check('api key set hai', $apiKeyProp->getValue($keyClient) === 'fake-key');
$keyClient->clearApiKey();
check('api key clear', $apiKeyProp->getValue($keyClient) === null);
$keyClient->setApiKey('fake-' . 'key-2');
check('api key phir set',
    $apiKeyProp->getValue($keyClient) === 'fake-key-2');
throws('api key whitespace', ValidationError::class, function () use ($keyClient) {
    $keyClient->setApiKey('a b');
});
throws('session token injection', ValidationError::class, function () {
    new GharBaseClient('http://127.0.0.1:8765', [
        'session_token' => 'tok; evil=1',
    ]);
});
throws('host cookie http par nahi', ValidationError::class, function () {
    new GharBaseClient('http://127.0.0.1:8765', [
        'session_cookie' => '__Host-gb_session',
        'session_token' => 'fake-tok',
    ]);
});

// Audit4 L1: filter column/op allowlist, unencodable kabhi null nahi.
throws('filter bad column colon', ValidationError::class, function () {
    (new GharFilter('a:b', 'eq', 1))->encode();
});
throws('filter bad column injection', ValidationError::class, function () {
    (new GharFilter('hidden:search_hi:"x",name', 'eq', 1))->encode();
});
throws('filter bad op encode', ValidationError::class, function () {
    (new GharFilter('balance', 'like', 1))->encode();
});
throws('filter inf value', ValidationError::class, function () {
    (new GharFilter('balance', 'eq', INF))->encode();
});
throws('filter nan value', ValidationError::class, function () {
    (new GharFilter('balance', 'eq', NAN))->encode();
});
throws('filter bad utf8 value', ValidationError::class, function () {
    (new GharFilter('title', 'eq', "\xB1\x31"))->encode();
});
throws('filter triple bad type', ValidationError::class, function () use ($gb) {
    $gb->listRows('grahak', ['filters' => [[['balance'], 'eq', 1]]]);
});

// Audit4 L3: var_dump challenge na dikhaye.
$e = new MfaRequiredError('code dalo', 'challenge-secret-188', 123);
$info = $e->__debugInfo();
check('mfa debugInfo redacted',
    $info['challengeToken'] === '[redacted]');
ob_start();
var_dump($e);
$dump = (string) ob_get_clean();
check('mfa var_dump redacted',
    strpos($dump, 'challenge-secret-188') === false
    && strpos($dump, '[redacted]') !== false);

// Audit4 L11: CRLF config/header values refuse.
foreach (['api_key', 'language', 'session_cookie', 'session_token'] as $key) {
    throws("crlf $key", ValidationError::class, function () use ($key) {
        new GharBaseClient('http://127.0.0.1:8765', [
            $key => "x\r\nInjected: y",
        ]);
    });
}
throws('api_key array type', ValidationError::class, function () {
    new GharBaseClient('http://127.0.0.1:8765', ['api_key' => ['x']]);
});

// Audit4 L12: checkId sirf int/string.
foreach ([true, null, 1.5, [], new stdClass()] as $badId) {
    throws('bad id type ' . gettype($badId), ValidationError::class,
        function () use ($gb, $badId) {
            $gb->getRow('grahak', $badId);
        });
}

// Audit4 L8: filename basename (private helper, reflection se).
$safe = new ReflectionMethod(GharBaseClient::class, 'safeFilename');
$safe->setAccessible(true);
check('filename traversal basename',
    $safe->invoke(null, '../../x.csv', 'fallback.csv') === 'x.csv');
check('filename windows traversal',
    $safe->invoke(null, '..\\..\\y.csv', 'fallback.csv') === 'y.csv');
check('filename dotdot fallback',
    $safe->invoke(null, '..', 'fallback.csv') === 'fallback.csv');
check('filename null fallback',
    $safe->invoke(null, null, 'fallback.csv') === 'fallback.csv');

// Audit4 L5: fail setup stale session/user saaf kare (port 9 band).
$stale = new GharBaseClient('http://127.0.0.1:9', [
    'session_token' => 'stale-token',
]);
$stale->user = ['email' => 'purana@example.com'];
try {
    $stale->setup('naya@example.com', 'lamba-raaz-188', 'tok');
    check('setup fail stale saaf', false);
} catch (NetworkError $ignored) {
    check('setup fail stale saaf',
        $stale->sessionToken() === null && $stale->user === null);
}

echo "\n$passed passed, $failed failed\n";
exit($failed === 0 ? 0 : 1);
