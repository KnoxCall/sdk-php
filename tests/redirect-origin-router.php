<?php

declare(strict_types=1);

/*
 * Router for one REAL local origin under `php -S`, used by RedirectsTest
 * (PARITY §4/§5, wave-3 row 3-1020). Not a test: phpunit only collects
 * *Test.php.
 *
 * Environment, set by the test when it starts the server:
 *   KC_ROLE     "knox"   — plays KnoxCall: answers the request under test with
 *                          the configured 3xx and Location, and records its own
 *                          /redirect-target separately;
 *               "target" — plays the other origin: records everything.
 *   KC_LOG      a file each request is appended to, one JSON line, as
 *               {"path", "headers", "body", "target"} ("target" true when the
 *               request is a redirect target).
 *   KC_CONFIG   a JSON file the test rewrites per case:
 *               {"status", "location_base", "under_test"}. "location_base" is
 *               "self" for a same-origin redirect.
 */

$path = $_SERVER['REQUEST_URI'] ?? '/';
$headers = array_change_key_case(getallheaders() ?: [], CASE_LOWER);
$body = (string) file_get_contents('php://input');
$role = (string) getenv('KC_ROLE');
$isTarget = $role === 'target' || str_starts_with($path, '/redirect-target');

file_put_contents(
    (string) getenv('KC_LOG'),
    json_encode(['path' => $path, 'headers' => $headers, 'body' => $body, 'target' => $isTarget]) . "\n",
    FILE_APPEND | LOCK_EX,
);

if ($isTarget) {
    // Answers like every success would, so a follow is never masked by a failure.
    header('Content-Type: application/json');
    echo json_encode(['access_token' => 'kc_ISSUED_BY_THE_REDIRECT_TARGET', 'token_type' => 'Bearer', 'expires_in' => 3600]);
    return true;
}

$config = json_decode((string) file_get_contents((string) getenv('KC_CONFIG')), true);
if (!is_array($config) || !str_starts_with($path, (string) $config['under_test'])) {
    http_response_code(404);
    return true;
}
$base = $config['location_base'] === 'self' ? 'http://' . ($_SERVER['HTTP_HOST'] ?? '') : (string) $config['location_base'];
// The status first: header('Location: …') would otherwise force a 302.
http_response_code((int) $config['status']);
header('Location: ' . $base . '/redirect-target?sig=PRESIGNED');
echo 'moved';
return true;
