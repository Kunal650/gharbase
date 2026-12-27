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

echo "\n$passed passed, $failed failed\n";
exit($failed === 0 ? 0 : 1);
