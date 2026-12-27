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
$keyClient->setApiKey('fake-key-2');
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

echo "\n$passed passed, $failed failed\n";
exit($failed === 0 ? 0 : 1);
