<?php
declare(strict_types=1);

/**
 * GharBase PHP SDK example — nakli data, localhost.
 * Chalao: php example/example.php [base-url]
 * Pehle GharBase server chal raha ho aur ek user bana ho.
 */

require_once __DIR__ . '/../src/GharBaseClient.php';

use GharBase\GharBaseClient;
use GharBase\GharFilter;
use GharBase\MfaRequiredError;

$base = $argv[1] ?? 'http://127.0.0.1:8765';
$gb = new GharBaseClient($base);

print_r($gb->health());

try {
    $user = $gb->login('ram@example.com', 'mera-lamba-password');
} catch (MfaRequiredError $e) {
    // Password sahi, session abhi nahi bana — code maango.
    echo "MFA code dalo: ";
    $code = trim((string) fgets(STDIN));
    $user = $gb->completeMfaLogin($e->challengeToken, $code);
}
echo 'Namaste, ', $user['email'], "\n";

$page = $gb->listRows('grahak', [
    'filters' => [new GharFilter('balance', 'gte', 100)],
    'sort' => '-balance',
    'limit' => 20,
]);
foreach ($page['rows'] as $row) {
    echo $row['name'], ' — ', $row['balance'], "\n";
}

// Hindi samajhkar khoj: kitab se पुस्तक bhi milegi.
$khoj = $gb->searchHi('kitabein', 'title', 'kitab');
echo 'Khoj mein mile: ', count($khoj['rows']), "\n";

// Realtime: pehle 5 event, phir band.
$seen = 0;
$gb->subscribe('grahak', function ($event) use (&$seen) {
    echo $event->event, ': ', json_encode($event->data), "\n";
    return ++$seen < 5;
}, 30.0);

$gb->logout();
